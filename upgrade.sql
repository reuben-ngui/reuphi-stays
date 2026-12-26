-- Run once in Supabase, after setup.sql.
alter table admins add role text not null default 'full';
alter table properties add weekly int default 0, add monthly int default 0;
alter table bookings add method text default 'M-Pesa';
create or replace function is_admin() returns boolean language sql security definer set search_path=public
 as $$ select exists(select 1 from admins where user_id=auth.uid() and role<>'none') $$;
create function can(a text) returns boolean language sql security definer set search_path=public
 as $$ select exists(select 1 from admins where user_id=auth.uid() and (role='full' or role=a or (role='finance' and a='bookings'))) $$;
drop policy manage on properties; drop policy manage on settings; drop policy manage on bookings;
create policy manage on properties for all using(can('properties')) with check(can('properties'));
create policy manage on settings for all using(can('full')) with check(can('full'));
create policy staff_read on bookings for select using(is_admin());
create policy manage on bookings for all using(can('bookings')) with check(can('bookings'));
drop policy photo_admin on storage.objects;
create policy photo_admin on storage.objects for all using(bucket_id='photos' and can('properties')) with check(bucket_id='photos' and can('properties'));
create table records(id uuid primary key, kind text not null, data jsonb not null);
alter table records enable row level security;
create function area(k text) returns text language sql as $$ select case k when 'expense' then 'finance' when 'review' then 'bookings' when 'guest' then 'bookings' else 'full' end $$;
create policy read on records for select using(is_admin() or (kind='review' and data->>'ok'='1'));
create policy review on records for insert with check(kind='review' and coalesce(data->>'ok','')='' and data->>'stars' ~ '^[1-5]$');
create policy manage on records for all using(can(area(kind))) with check(can(area(kind)));
create or replace function guard_booking() returns trigger language plpgsql security definer set search_path=public as $$
declare p properties; s jsonb; n int; t numeric;
begin
 if not can('bookings') then
  select * into p from properties where id=new.property_id and active;
  if p.id is null or new.check_in<current_date or new.guests<1 or new.guests>p.guests then raise exception 'Invalid booking'; end if;
  n:=new.check_out-new.check_in; select data into s from settings where id=1;
  t:=case when n>=28 and p.monthly>0 then p.monthly*n/30.0 when n>=7 and p.weekly>0 then p.weekly*n/7.0 else p.price*n end;
  if coalesce(s->>'pct','')<>'' and new.check_in between nullif(s->>'from','')::date and nullif(s->>'to','')::date
   then t:=t*(1-least((s->>'pct')::numeric,90)/100); end if;
  new.total:=round(t); new.paid:=0; new.status:='Pending';
 end if;
 return new;
end $$;
create function taken(pid uuid) returns table(check_in date,check_out date) language sql security definer set search_path=public
 as $$ select check_in,check_out from bookings where property_id=pid and status in('Confirmed','Checked In') $$;
create table audit(id bigserial primary key, at timestamptz default now(), who text, what text);
alter table audit enable row level security;
create policy read on audit for select using(can('full'));
create function log_it() returns trigger language plpgsql security definer set search_path=public as $$
begin if auth.uid() is not null then insert into audit(who,what) values(auth.jwt()->>'email',tg_op||' '||tg_table_name); end if; return null; end $$;
create trigger log after insert or update or delete on properties for each row execute function log_it();
create trigger log after insert or update or delete on bookings for each row execute function log_it();
create trigger log after insert or update or delete on settings for each row execute function log_it();
create trigger log after insert or update or delete on records for each row execute function log_it();
create function set_staff(mail text, r text) returns void language plpgsql security definer set search_path=public as $$
declare u uuid;
begin
 if not can('full') then raise exception 'Full administrators only'; end if;
 select id into u from auth.users where lower(email)=lower(mail);
 if u is null then raise exception 'Create this login in Supabase first'; end if;
 if u=auth.uid() then raise exception 'You cannot change your own role'; end if;
 insert into admins(user_id,role) values(u,r) on conflict(user_id) do update set role=excluded.role;
end $$;
