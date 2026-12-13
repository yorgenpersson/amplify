-- Run only in a dedicated Amplify Agency project.
create table public.amplify_admins(user_id uuid primary key references auth.users(id) on delete cascade);
alter table public.amplify_admins enable row level security;
create policy own_admin on public.amplify_admins for select to authenticated using(user_id=auth.uid());
grant select on public.amplify_admins to authenticated;
create table public.amplify_requests(id uuid primary key default gen_random_uuid(), created_at timestamptz not null default now(), name text not null, email text, phone text, company text, service text, description text not null, budget text, status text not null default 'new' check(status in ('new','contacted','qualified','closed')), notes text not null default '');
alter table public.amplify_requests enable row level security;
revoke all on public.amplify_requests from anon,authenticated;
grant select,update(status,notes) on public.amplify_requests to authenticated;
create policy admin_read on public.amplify_requests for select to authenticated using(exists(select 1 from public.amplify_admins a where a.user_id=auth.uid()));
create policy admin_update on public.amplify_requests for update to authenticated using(exists(select 1 from public.amplify_admins a where a.user_id=auth.uid())) with check(exists(select 1 from public.amplify_admins a where a.user_id=auth.uid()));
create or replace function public.amplify_submit_request(p_id uuid,p_name text,p_email text,p_phone text,p_company text,p_service text,p_description text,p_budget text) returns text language plpgsql security definer set search_path='' as $$ begin
if char_length(p_name) not between 2 and 120 or char_length(p_description) not between 10 and 5000 or char_length(p_email)>200 or char_length(p_phone)>40 or char_length(p_company)>200 or char_length(p_service)>300 or char_length(p_budget)>100 or (coalesce(p_email,'')='' and coalesce(p_phone,'')='') then raise exception 'Invalid request'; end if;
perform pg_advisory_xact_lock(hashtext(lower(coalesce(nullif(p_email,''),p_phone))));
if not exists(select 1 from public.amplify_requests where id=p_id) and (select count(*) from public.amplify_requests where created_at>now()-interval '1 hour' and ((p_email<>'' and email=p_email) or (p_phone<>'' and phone=p_phone)))>=5 then raise exception 'Too many requests'; end if;
insert into public.amplify_requests(id,name,email,phone,company,service,description,budget) values(p_id,p_name,p_email,p_phone,p_company,p_service,p_description,p_budget) on conflict(id) do nothing;
return 'AMP-'||upper(left(p_id::text,8)); end $$;
revoke all on function public.amplify_submit_request(uuid,text,text,text,text,text,text,text) from public;
grant execute on function public.amplify_submit_request(uuid,text,text,text,text,text,text,text) to anon,authenticated;
-- Add existing verified administrator manually: insert into public.amplify_admins(user_id) values ('AUTH_USER_UUID');