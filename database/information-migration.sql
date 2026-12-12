-- Migration additive 46 Prediction -> 46 INFORMATION.
-- Elle conserve les comptes et les votes existants; aucun enregistrement n'est supprimé.
-- À exécuter dans Supabase > SQL Editor avant la mise en ligne.

alter table public.users alter column diamonds set default 0;
alter table public.users alter column energy set default 0;
alter table public.votes alter column diamonds set default 0;
alter table public.votes drop constraint if exists votes_diamonds_check;
alter table public.votes drop constraint if exists votes_diamonds_nonnegative;
alter table public.votes add constraint votes_diamonds_nonnegative check (diamonds >= 0);
alter table public.predictions alter column closes_at drop not null;

create table if not exists public.media_publications (
  id uuid primary key default gen_random_uuid(),
  title text not null,
  slug text not null unique,
  content_type text not null default 'article' check (content_type in ('article','media','video','communique','photo')),
  description text not null default '',
  body text not null default '',
  image_url text,
  video_url text,
  author_name text not null default 'La rédaction',
  source_name text not null,
  source_url text not null,
  category text not null default 'Actualité',
  status text not null default 'draft' check (status in ('draft','published','archived')),
  published_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  constraint media_title_length check (length(trim(title)) between 3 and 180),
  constraint media_source_name_length check (length(trim(source_name)) between 1 and 120)
);
create index if not exists media_publications_type_date_idx on public.media_publications(content_type,status,published_at desc);

create table if not exists public.prediction_likes (
  prediction_id uuid not null references public.predictions(id) on delete cascade,
  user_id uuid not null references public.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (prediction_id,user_id)
);
create index if not exists prediction_likes_user_idx on public.prediction_likes(user_id);
alter table public.prediction_likes enable row level security;

create table if not exists public.comments (
  id uuid primary key default gen_random_uuid(),
  prediction_id uuid not null references public.predictions(id) on delete cascade,
  user_id uuid not null references public.users(id) on delete cascade,
  body text not null check (length(trim(body)) between 1 and 500),
  status text not null default 'visible',
  created_at timestamptz not null default now()
);
create index if not exists comments_prediction_date_idx on public.comments(prediction_id,created_at desc);
alter table public.comments enable row level security;

create table if not exists public.comment_likes (
  comment_id uuid not null references public.comments(id) on delete cascade,
  user_id uuid not null references public.users(id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (comment_id,user_id)
);
create index if not exists comment_likes_user_idx on public.comment_likes(user_id);
alter table public.comment_likes enable row level security;

create table if not exists public.media_partners (
  id uuid primary key default gen_random_uuid(),
  name text not null unique,
  logo_url text,
  site_url text not null,
  description text not null default '',
  created_at timestamptz not null default now(),
  constraint media_partner_name_length check (length(trim(name)) between 2 and 120)
);

insert into storage.buckets (id, name, public)
values ('46information-media', '46information-media', true)
on conflict (id) do nothing;

alter table public.media_publications enable row level security;
alter table public.media_partners enable row level security;

-- Remplace l'ancienne fonction de mise par un vote gratuit, conservant la même
-- signature d'appel pour faciliter le déploiement sans toucher aux anciens votes.
create or replace function public.cast_prediction_vote(
  p_prediction_id uuid, p_user_id uuid, p_choice text, p_diamonds integer default 0
) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare
  v_user public.users%rowtype;
  v_prediction public.predictions%rowtype;
  v_vote public.votes%rowtype;
begin
  if p_choice not in ('yes','no') then return jsonb_build_object('error','invalid_vote'); end if;
  select * into v_user from public.users where id=p_user_id and status='active' for update;
  if not found then return jsonb_build_object('error','user_unavailable'); end if;
  select * into v_prediction from public.predictions where id=p_prediction_id for update;
  if not found then return jsonb_build_object('error','prediction_not_found'); end if;
  if v_prediction.status <> 'open' then return jsonb_build_object('error','prediction_closed'); end if;
  if exists(select 1 from public.votes where prediction_id=p_prediction_id and user_id=p_user_id) then
    return jsonb_build_object('error','already_voted');
  end if;
  insert into public.votes(prediction_id,user_id,choice,diamonds)
    values(p_prediction_id,p_user_id,p_choice,0) returning * into v_vote;
  return jsonb_build_object('ok',true,'vote',jsonb_build_object(
    'id',v_vote.id,'prediction_id',v_vote.prediction_id,'user_id',v_vote.user_id,
    'choice',v_vote.choice,'created_at',v_vote.created_at,'username',v_user.username));
end; $$;
revoke all on function public.cast_prediction_vote(uuid,uuid,text,integer) from public,anon,authenticated;
grant execute on function public.cast_prediction_vote(uuid,uuid,text,integer) to service_role;
notify pgrst, 'reload schema';
