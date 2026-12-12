-- 46 Prediction: persistent votes, prediction likes and shared comments.
-- Run once in the Supabase SQL Editor for the existing project.

create table if not exists public.prediction_likes (
  prediction_id uuid not null references public.predictions(id) on delete cascade,
  user_id uuid not null references public.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (prediction_id, user_id)
);

create index if not exists prediction_likes_user_idx on public.prediction_likes(user_id);
alter table public.prediction_likes enable row level security;

create or replace function public.cast_prediction_vote(
  p_prediction_id uuid,
  p_user_id uuid,
  p_choice text,
  p_diamonds integer
) returns jsonb
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user public.users%rowtype;
  v_prediction public.predictions%rowtype;
  v_vote public.votes%rowtype;
begin
  if p_choice not in ('yes', 'no') or p_diamonds < 1 then
    return jsonb_build_object('error', 'invalid_vote');
  end if;

  select * into v_user
    from public.users
    where id = p_user_id and status = 'active'
    for update;
  if not found then
    return jsonb_build_object('error', 'user_unavailable');
  end if;

  select * into v_prediction
    from public.predictions
    where id = p_prediction_id
    for update;
  if not found then
    return jsonb_build_object('error', 'prediction_not_found');
  end if;
  if v_prediction.status <> 'open' or v_prediction.closes_at is null or v_prediction.closes_at <= now() then
    return jsonb_build_object('error', 'prediction_closed');
  end if;
  if p_diamonds < v_prediction.min_diamonds then
    return jsonb_build_object('error', 'stake_too_small');
  end if;
  if exists (select 1 from public.votes where prediction_id = p_prediction_id and user_id = p_user_id) then
    return jsonb_build_object('error', 'already_voted');
  end if;
  if v_user.diamonds < p_diamonds then
    return jsonb_build_object('error', 'insufficient_diamonds');
  end if;

  update public.users
    set diamonds = diamonds - p_diamonds, updated_at = now()
    where id = p_user_id
    returning * into v_user;

  insert into public.votes (prediction_id, user_id, choice, diamonds)
    values (p_prediction_id, p_user_id, p_choice, p_diamonds)
    returning * into v_vote;

  insert into public.wallet_transactions (user_id, currency, amount, reason, prediction_id)
    values (p_user_id, 'diamonds', -p_diamonds, 'prediction_stake', p_prediction_id);

  return jsonb_build_object(
    'ok', true,
    'user', jsonb_build_object('id', v_user.id, 'username', v_user.username, 'diamonds', v_user.diamonds, 'energy', v_user.energy),
    'vote', jsonb_build_object('id', v_vote.id, 'prediction_id', v_vote.prediction_id, 'user_id', v_vote.user_id, 'choice', v_vote.choice, 'diamonds', v_vote.diamonds, 'created_at', v_vote.created_at, 'username', v_user.username)
  );
end;
$$;

revoke all on function public.cast_prediction_vote(uuid, uuid, text, integer) from public, anon, authenticated;
grant execute on function public.cast_prediction_vote(uuid, uuid, text, integer) to service_role;

notify pgrst, 'reload schema';
