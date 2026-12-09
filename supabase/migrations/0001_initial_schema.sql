-- SundayCircle initial database foundation
-- Apply in Supabase SQL Editor. All user-owned data is protected by RLS.
create extension if not exists pgcrypto with schema extensions;

create type public.circle_role as enum ('owner', 'admin', 'member');
create type public.memory_visibility as enum ('circle', 'private');

create table public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text not null default '',
  avatar_path text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.circles (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(trim(name)) between 2 and 60),
  description text not null default '' check (char_length(description) <= 300),
  created_by uuid not null references auth.users(id) on delete restrict,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.circle_members (
  circle_id uuid not null references public.circles(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  role public.circle_role not null default 'member',
  joined_at timestamptz not null default now(),
  primary key (circle_id, user_id)
);

create table public.memories (
  id uuid primary key default gen_random_uuid(),
  circle_id uuid not null references public.circles(id) on delete cascade,
  author_id uuid not null references auth.users(id) on delete restrict,
  title text not null check (char_length(trim(title)) between 1 and 120),
  body text not null default '' check (char_length(body) <= 5000),
  memory_date date not null default current_date,
  visibility public.memory_visibility not null default 'circle',
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.memory_media (
  id uuid primary key default gen_random_uuid(),
  memory_id uuid not null references public.memories(id) on delete cascade,
  circle_id uuid not null references public.circles(id) on delete cascade,
  uploaded_by uuid not null references auth.users(id) on delete restrict,
  storage_path text not null unique,
  media_type text not null check (media_type in ('image/jpeg','image/png','image/webp')),
  byte_size bigint not null check (byte_size > 0 and byte_size <= 10485760),
  created_at timestamptz not null default now()
);

create table public.memory_comments (
  id uuid primary key default gen_random_uuid(),
  memory_id uuid not null references public.memories(id) on delete cascade,
  author_id uuid not null references auth.users(id) on delete restrict,
  body text not null check (char_length(trim(body)) between 1 and 1000),
  created_at timestamptz not null default now()
);

create table public.memory_reactions (
  memory_id uuid not null references public.memories(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  reaction text not null check (reaction in ('heart','smile','celebrate','hug')),
  created_at timestamptz not null default now(),
  primary key (memory_id, user_id, reaction)
);

create table public.circle_invites (
  id uuid primary key default gen_random_uuid(),
  circle_id uuid not null references public.circles(id) on delete cascade,
  created_by uuid not null references auth.users(id) on delete restrict,
  token_hash text not null unique,
  expires_at timestamptz not null,
  max_uses integer not null default 1 check (max_uses between 1 and 25),
  uses integer not null default 0 check (uses >= 0 and uses <= max_uses),
  revoked_at timestamptz,
  created_at timestamptz not null default now()
);

create index circles_created_by_idx on public.circles(created_by);
create index circle_members_user_idx on public.circle_members(user_id);
create index memories_circle_date_idx on public.memories(circle_id, memory_date desc);
create index memories_author_idx on public.memories(author_id);
create index memory_media_circle_idx on public.memory_media(circle_id);
create index memory_comments_memory_idx on public.memory_comments(memory_id, created_at);
create index circle_invites_circle_idx on public.circle_invites(circle_id);

create or replace function public.set_updated_at()
returns trigger language plpgsql set search_path = ''
as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

create trigger profiles_updated_at before update on public.profiles
for each row execute function public.set_updated_at();
create trigger circles_updated_at before update on public.circles
for each row execute function public.set_updated_at();
create trigger memories_updated_at before update on public.memories
for each row execute function public.set_updated_at();

-- SECURITY DEFINER helpers avoid recursive RLS policy evaluation.
create or replace function public.is_circle_member(target_circle uuid)
returns boolean language sql stable security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.circle_members cm
    where cm.circle_id = target_circle and cm.user_id = (select auth.uid())
  );
$$;

create or replace function public.has_circle_role(target_circle uuid, allowed_roles public.circle_role[])
returns boolean language sql stable security definer
set search_path = ''
as $$
  select exists (
    select 1 from public.circle_members cm
    where cm.circle_id = target_circle
      and cm.user_id = (select auth.uid())
      and cm.role = any(allowed_roles)
  );
$$;

alter table public.profiles enable row level security;
alter table public.circles enable row level security;
alter table public.circle_members enable row level security;
alter table public.memories enable row level security;
alter table public.memory_media enable row level security;
alter table public.memory_comments enable row level security;
alter table public.memory_reactions enable row level security;
alter table public.circle_invites enable row level security;

create policy "profiles_select_self_or_circle_members" on public.profiles
for select to authenticated using (
  id = (select auth.uid())
  or exists (
    select 1
    from public.circle_members viewer
    join public.circle_members target on target.circle_id = viewer.circle_id
    where viewer.user_id = (select auth.uid()) and target.user_id = profiles.id
  )
);
create policy "profiles_insert_self" on public.profiles
for insert to authenticated with check (id = (select auth.uid()));
create policy "profiles_update_self" on public.profiles
for update to authenticated using (id = (select auth.uid())) with check (id = (select auth.uid()));

create policy "circles_select_members" on public.circles
for select to authenticated using (public.is_circle_member(id));
create policy "circles_insert_creator" on public.circles
for insert to authenticated with check (created_by = (select auth.uid()));
create policy "circles_update_admins" on public.circles
for update to authenticated using (public.has_circle_role(id, array['owner','admin']::public.circle_role[]))
with check (public.has_circle_role(id, array['owner','admin']::public.circle_role[]));
create policy "circles_delete_owner" on public.circles
for delete to authenticated using (public.has_circle_role(id, array['owner']::public.circle_role[]));

create policy "members_select_circle" on public.circle_members
for select to authenticated using (public.is_circle_member(circle_id));
create policy "members_insert_admin" on public.circle_members
for insert to authenticated with check (public.has_circle_role(circle_id, array['owner','admin']::public.circle_role[]));
create policy "members_update_admin" on public.circle_members
for update to authenticated using (public.has_circle_role(circle_id, array['owner','admin']::public.circle_role[]))
with check (public.has_circle_role(circle_id, array['owner','admin']::public.circle_role[]));
create policy "members_delete_admin_or_self" on public.circle_members
for delete to authenticated using (
  user_id = (select auth.uid())
  or public.has_circle_role(circle_id, array['owner','admin']::public.circle_role[])
);

create policy "memories_select_circle" on public.memories
for select to authenticated using (
  public.is_circle_member(circle_id)
  and (visibility = 'circle' or author_id = (select auth.uid()))
);
create policy "memories_insert_member" on public.memories
for insert to authenticated with check (
  author_id = (select auth.uid()) and public.is_circle_member(circle_id)
);
create policy "memories_update_author_or_admin" on public.memories
for update to authenticated using (
  author_id = (select auth.uid())
  or public.has_circle_role(circle_id, array['owner','admin']::public.circle_role[])
) with check (
  author_id = (select auth.uid())
  or public.has_circle_role(circle_id, array['owner','admin']::public.circle_role[])
);
create policy "memories_delete_author_or_admin" on public.memories
for delete to authenticated using (
  author_id = (select auth.uid())
  or public.has_circle_role(circle_id, array['owner','admin']::public.circle_role[])
);

create policy "media_select_visible_memory" on public.memory_media
for select to authenticated using (
  public.is_circle_member(circle_id)
  and exists (
    select 1 from public.memories m
    where m.id = memory_id and m.circle_id = memory_media.circle_id
      and (m.visibility = 'circle' or m.author_id = (select auth.uid()))
  )
);
create policy "media_insert_own_memory" on public.memory_media
for insert to authenticated with check (
  uploaded_by = (select auth.uid())
  and public.is_circle_member(circle_id)
  and exists (
    select 1 from public.memories m
    where m.id = memory_id and m.circle_id = memory_media.circle_id
      and m.author_id = (select auth.uid())
  )
);
create policy "media_delete_uploader_or_admin" on public.memory_media
for delete to authenticated using (
  uploaded_by = (select auth.uid())
  or public.has_circle_role(circle_id, array['owner','admin']::public.circle_role[])
);

create policy "comments_select_circle" on public.memory_comments
for select to authenticated using (
  exists (select 1 from public.memories m where m.id = memory_id and public.is_circle_member(m.circle_id)
    and (m.visibility = 'circle' or m.author_id = (select auth.uid())))
);
create policy "comments_insert_member" on public.memory_comments
for insert to authenticated with check (
  author_id = (select auth.uid()) and exists (
    select 1 from public.memories m where m.id = memory_id and public.is_circle_member(m.circle_id)
      and m.visibility = 'circle'
  )
);
create policy "comments_delete_author" on public.memory_comments
for delete to authenticated using (author_id = (select auth.uid()));

create policy "reactions_select_circle" on public.memory_reactions
for select to authenticated using (
  exists (select 1 from public.memories m where m.id = memory_id and public.is_circle_member(m.circle_id)
    and (m.visibility = 'circle' or m.author_id = (select auth.uid())))
);
create policy "reactions_insert_self" on public.memory_reactions
for insert to authenticated with check (
  user_id = (select auth.uid()) and exists (
    select 1 from public.memories m where m.id = memory_id and public.is_circle_member(m.circle_id)
      and m.visibility = 'circle'
  )
);
create policy "reactions_delete_self" on public.memory_reactions
for delete to authenticated using (user_id = (select auth.uid()));

create policy "invites_select_admin" on public.circle_invites
for select to authenticated using (public.has_circle_role(circle_id, array['owner','admin']::public.circle_role[]));
create policy "invites_insert_admin" on public.circle_invites
for insert to authenticated with check (
  created_by = (select auth.uid())
  and public.has_circle_role(circle_id, array['owner','admin']::public.circle_role[])
);
create policy "invites_update_admin" on public.circle_invites
for update to authenticated using (public.has_circle_role(circle_id, array['owner','admin']::public.circle_role[]))
with check (public.has_circle_role(circle_id, array['owner','admin']::public.circle_role[]));
create policy "invites_delete_admin" on public.circle_invites
for delete to authenticated using (public.has_circle_role(circle_id, array['owner','admin']::public.circle_role[]));

-- No public/anonymous access policies are created. Keep service-role keys server-side only.


-- Bootstrap helpers: the first circle owner and invitation flow must be atomic.
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, display_name)
  values (new.id, coalesce(new.raw_user_meta_data ->> 'display_name', ''))
  on conflict (id) do nothing;
  return new;
end;
$$;

create trigger on_auth_user_created
after insert on auth.users
for each row execute function public.handle_new_user();

create or replace function public.create_circle(circle_name text, circle_description text default '')
returns uuid language plpgsql security definer
set search_path = ''
as $$
declare
  new_circle_id uuid;
  current_user_id uuid := auth.uid();
begin
  if current_user_id is null then
    raise exception 'Authentication required';
  end if;
  if char_length(trim(circle_name)) < 2 or char_length(trim(circle_name)) > 60 then
    raise exception 'Circle name must be between 2 and 60 characters';
  end if;
  if char_length(coalesce(circle_description, '')) > 300 then
    raise exception 'Description is too long';
  end if;
  insert into public.circles (name, description, created_by)
  values (trim(circle_name), coalesce(circle_description, ''), current_user_id)
  returning id into new_circle_id;
  insert into public.circle_members (circle_id, user_id, role)
  values (new_circle_id, current_user_id, 'owner');
  return new_circle_id;
end;
$$;

create or replace function public.create_circle_invite(target_circle uuid, valid_days integer default 7, allowed_uses integer default 1)
returns text language plpgsql security definer
set search_path = ''
as $$
declare
  raw_token text;
begin
  if auth.uid() is null or not public.has_circle_role(target_circle, array['owner','admin']::public.circle_role[]) then
    raise exception 'Not allowed';
  end if;
  if valid_days < 1 or valid_days > 30 or allowed_uses < 1 or allowed_uses > 25 then
    raise exception 'Invalid invite settings';
  end if;
  raw_token := encode(extensions.gen_random_bytes(32), 'hex');
  insert into public.circle_invites (circle_id, created_by, token_hash, expires_at, max_uses)
  values (target_circle, auth.uid(), encode(extensions.digest(raw_token, 'sha256'), 'hex'),
    now() + make_interval(days => valid_days), allowed_uses);
  return raw_token;
end;
$$;

create or replace function public.accept_circle_invite(raw_token text)
returns uuid language plpgsql security definer
set search_path = ''
as $$
declare
  invite_row public.circle_invites%rowtype;
begin
  if auth.uid() is null then
    raise exception 'Authentication required';
  end if;
  if raw_token is null or char_length(raw_token) <> 64 then
    raise exception 'Invalid invitation';
  end if;
  select * into invite_row
  from public.circle_invites
  where token_hash = encode(digest(raw_token, 'sha256'), 'hex')
  for update;
  if not found or invite_row.revoked_at is not null or invite_row.expires_at <= now()
     or invite_row.uses >= invite_row.max_uses then
    raise exception 'Invitation is invalid or expired';
  end if;
  insert into public.circle_members (circle_id, user_id, role)
  values (invite_row.circle_id, auth.uid(), 'member')
  on conflict (circle_id, user_id) do nothing;
  update public.circle_invites
  set uses = uses + 1
  where id = invite_row.id;
  return invite_row.circle_id;
end;
$$;

revoke all on function public.create_circle(text, text) from public, anon;
revoke all on function public.create_circle_invite(uuid, integer, integer) from public, anon;
revoke all on function public.accept_circle_invite(text) from public, anon;
grant execute on function public.create_circle(text, text) to authenticated;
grant execute on function public.create_circle_invite(uuid, integer, integer) to authenticated;
grant execute on function public.accept_circle_invite(text) to authenticated;
