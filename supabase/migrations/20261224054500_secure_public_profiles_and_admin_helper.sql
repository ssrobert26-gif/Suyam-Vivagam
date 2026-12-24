-- Secure public profile summaries and keep admin authorization helpers out of the exposed API schema.
-- Applied to the live Supabase project on 2026-12-24 and verified with role/trigger checks.

begin;

create schema if not exists private;
revoke all on schema private from public, anon;
grant usage on schema private to authenticated;

create or replace function private.is_admin()
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, public, auth
as $function$
  select exists (
    select 1
    from public.admin_users
    where user_id = auth.uid()
  );
$function$;

revoke all on function private.is_admin() from public, anon;
grant execute on function private.is_admin() to authenticated;

create or replace function public.is_admin()
returns boolean
language sql
stable
security invoker
set search_path = pg_catalog, public, private
as $function$
  select private.is_admin();
$function$;

revoke all on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;

drop view public.public_profiles;

create table public.public_profiles (
  source_profile_id uuid primary key references public.member_profiles(id) on delete cascade,
  profile_code text,
  gender text not null,
  age integer,
  height_cm integer,
  marital_status text,
  religion text,
  community text,
  mother_tongue text,
  district text,
  education text,
  occupation text,
  is_verified boolean not null default false,
  created_at timestamptz not null,
  updated_at timestamptz not null
);

alter table public.public_profiles enable row level security;

create policy "Anyone can read approved public profile summaries"
on public.public_profiles
for select
to anon, authenticated
using (true);

grant select (
  profile_code, gender, age, height_cm, marital_status, religion,
  community, mother_tongue, district, education, occupation,
  is_verified, created_at, updated_at
) on public.public_profiles to anon, authenticated;

create or replace function private.sync_public_profile()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public
as $function$
begin
  if tg_op = 'DELETE' then
    delete from public.public_profiles
    where source_profile_id = old.id;
    return old;
  end if;

  if new.status in ('approved', 'verified') then
    insert into public.public_profiles (
      source_profile_id, profile_code, gender, age, height_cm,
      marital_status, religion, community, mother_tongue, district,
      education, occupation, is_verified, created_at, updated_at
    ) values (
      new.id, new.profile_code, new.gender,
      extract(year from age(current_date, new.dob))::integer,
      new.height_cm, new.marital_status, new.religion, new.community,
      new.mother_tongue, new.district, new.education, new.occupation,
      (new.status = 'verified'), new.created_at, new.updated_at
    )
    on conflict (source_profile_id) do update set
      profile_code = excluded.profile_code,
      gender = excluded.gender,
      age = excluded.age,
      height_cm = excluded.height_cm,
      marital_status = excluded.marital_status,
      religion = excluded.religion,
      community = excluded.community,
      mother_tongue = excluded.mother_tongue,
      district = excluded.district,
      education = excluded.education,
      occupation = excluded.occupation,
      is_verified = excluded.is_verified,
      created_at = excluded.created_at,
      updated_at = excluded.updated_at;
  else
    delete from public.public_profiles
    where source_profile_id = new.id;
  end if;

  return new;
end;
$function$;

revoke all on function private.sync_public_profile() from public, anon, authenticated;

create trigger sync_public_profile
after insert or update or delete on public.member_profiles
for each row execute function private.sync_public_profile();

insert into public.public_profiles (
  source_profile_id, profile_code, gender, age, height_cm,
  marital_status, religion, community, mother_tongue, district,
  education, occupation, is_verified, created_at, updated_at
)
select
  id, profile_code, gender,
  extract(year from age(current_date, dob))::integer,
  height_cm, marital_status, religion, community, mother_tongue,
  district, education, occupation, (status = 'verified'), created_at, updated_at
from public.member_profiles
where status in ('approved', 'verified')
on conflict (source_profile_id) do update set
  profile_code = excluded.profile_code,
  gender = excluded.gender,
  age = excluded.age,
  height_cm = excluded.height_cm,
  marital_status = excluded.marital_status,
  religion = excluded.religion,
  community = excluded.community,
  mother_tongue = excluded.mother_tongue,
  district = excluded.district,
  education = excluded.education,
  occupation = excluded.occupation,
  is_verified = excluded.is_verified,
  created_at = excluded.created_at,
  updated_at = excluded.updated_at;

-- Remove table-level capabilities that browser clients do not need.
revoke truncate, references, trigger
on all tables in schema public
from anon, authenticated;

commit;
