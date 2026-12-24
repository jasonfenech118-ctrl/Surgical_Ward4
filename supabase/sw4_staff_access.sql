-- =====================================================================
-- SW4 staff access (permissions) — run once in Supabase → SQL Editor.
-- Safe to run more than once. Adds new objects only; nothing existing
-- is changed or deleted.
--
-- Who can change access: Svetlana and Jason (the emails in
-- sw4_access_is_owner below). Everyone else can only read their own.
-- =====================================================================

-- 1. Who has which extra (or removed) access.
--    No row = the person's normal role default applies.
create table if not exists public.sw4_staff_access (
  ward_code   text        not null default 'SW4',
  staff_email text        not null,
  permission  text        not null,
  granted     boolean     not null,
  updated_by  text,
  updated_at  timestamptz not null default now(),
  primary key (ward_code, staff_email, permission)
);

-- 2. History of every change (who changed what, and when).
create table if not exists public.sw4_staff_access_log (
  id          bigserial   primary key,
  ward_code   text        not null,
  staff_email text        not null,
  permission  text        not null,
  granted     boolean,              -- null = put back to the role default
  changed_by  text,
  changed_at  timestamptz not null default now()
);

-- Lock both tables: no direct reads or writes from the app.
-- All access goes through the functions below.
alter table public.sw4_staff_access     enable row level security;
alter table public.sw4_staff_access_log enable row level security;
revoke all on public.sw4_staff_access     from anon, authenticated;
revoke all on public.sw4_staff_access_log from anon, authenticated;

-- 3. The list of permissions that can be given or removed.
create or replace function public.sw4_access_permissions()
returns text[] language sql immutable as $$
  select array[
    'page_daily','page_leave','page_cod','page_records',
    'page_ward_staff','page_kpi','page_audit',
    'edit_roster','approve_requests','manage_staff','cod_for_others'
  ]::text[];
$$;

-- 4. Is the signed-in person allowed to manage access?
create or replace function public.sw4_access_is_owner()
returns boolean language sql stable security definer set search_path = public as $$
  select lower(coalesce(auth.jwt() ->> 'email', '')) in (
    'svetlana.fenech@gov.mt',
    'jason.fenech@gov.mt'
  );
$$;

-- 5. My own access (used by the app when anyone signs in).
create or replace function public.sw4_get_my_access(p_ward_code text default 'SW4')
returns table (permission text, granted boolean)
language sql stable security definer set search_path = public as $$
  select a.permission, a.granted
  from public.sw4_staff_access a
  where a.ward_code = coalesce(p_ward_code, 'SW4')
    and a.staff_email = lower(coalesce(auth.jwt() ->> 'email', ''));
$$;

-- 6. Everyone's access on the ward (Access page; owners only).
create or replace function public.sw4_get_ward_access(p_ward_code text default 'SW4')
returns table (staff_email text, permission text, granted boolean, updated_by text, updated_at timestamptz)
language plpgsql stable security definer set search_path = public as $$
begin
  if not public.sw4_access_is_owner() then
    raise exception 'Only Svetlana or Jason can view access settings.' using errcode = '42501';
  end if;
  return query
    select a.staff_email, a.permission, a.granted, a.updated_by, a.updated_at
    from public.sw4_staff_access a
    where a.ward_code = coalesce(p_ward_code, 'SW4')
    order by a.staff_email, a.permission;
end;
$$;

-- 7. Give, remove, or reset (p_granted = null) one permission (owners only).
create or replace function public.sw4_set_staff_access(
  p_staff_email text,
  p_permission  text,
  p_granted     boolean,
  p_ward_code   text default 'SW4'
) returns void
language plpgsql volatile security definer set search_path = public as $$
declare
  v_email text := lower(trim(coalesce(p_staff_email, '')));
  v_ward  text := coalesce(nullif(trim(p_ward_code), ''), 'SW4');
  v_by    text := lower(coalesce(auth.jwt() ->> 'email', ''));
begin
  if not public.sw4_access_is_owner() then
    raise exception 'Only Svetlana or Jason can change access.' using errcode = '42501';
  end if;
  if v_email = '' or position('@' in v_email) = 0 then
    raise exception 'This staff member has no email address, so access cannot be set. Add their email in My Ward Staff first.';
  end if;
  if not (p_permission = any (public.sw4_access_permissions())) then
    raise exception 'Unknown permission: %', p_permission;
  end if;

  if p_granted is null then
    delete from public.sw4_staff_access
     where ward_code = v_ward and staff_email = v_email and permission = p_permission;
  else
    insert into public.sw4_staff_access (ward_code, staff_email, permission, granted, updated_by, updated_at)
    values (v_ward, v_email, p_permission, p_granted, v_by, now())
    on conflict (ward_code, staff_email, permission)
    do update set granted = excluded.granted, updated_by = excluded.updated_by, updated_at = now();
  end if;

  insert into public.sw4_staff_access_log (ward_code, staff_email, permission, granted, changed_by)
  values (v_ward, v_email, p_permission, p_granted, v_by);
end;
$$;

-- 8. Helper for the database's own checks: "may the signed-in person do X?"
--    Existing functions can call this, e.g.
--      if not public.sw4_has_access('approve_requests') then raise exception ...
create or replace function public.sw4_has_access(p_permission text, p_ward_code text default 'SW4')
returns boolean language sql stable security definer set search_path = public as $$
  select public.sw4_access_is_owner() or coalesce((
    select a.granted from public.sw4_staff_access a
    where a.ward_code = coalesce(p_ward_code, 'SW4')
      and a.staff_email = lower(coalesce(auth.jwt() ->> 'email', ''))
      and a.permission = p_permission
  ), p_permission in ('page_daily','page_leave','page_cod','page_records'));  -- everyday pages are on unless removed
$$;

-- Only signed-in users may call these.
revoke all on function public.sw4_access_permissions()                    from public, anon;
revoke all on function public.sw4_access_is_owner()                       from public, anon;
revoke all on function public.sw4_get_my_access(text)                     from public, anon;
revoke all on function public.sw4_get_ward_access(text)                   from public, anon;
revoke all on function public.sw4_set_staff_access(text, text, boolean, text) from public, anon;
revoke all on function public.sw4_has_access(text, text)                  from public, anon;
grant execute on function public.sw4_access_permissions()                    to authenticated;
grant execute on function public.sw4_access_is_owner()                       to authenticated;
grant execute on function public.sw4_get_my_access(text)                     to authenticated;
grant execute on function public.sw4_get_ward_access(text)                   to authenticated;
grant execute on function public.sw4_set_staff_access(text, text, boolean, text) to authenticated;
grant execute on function public.sw4_has_access(text, text)                  to authenticated;
