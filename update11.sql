-- الأصدقاء
create table if not exists friendships (
  from_id uuid not null default auth.uid() references profiles on delete cascade,
  to_id uuid not null references profiles on delete cascade,
  accepted boolean not null default false,
  created_at timestamptz not null default now(),
  primary key (from_id, to_id),
  check (from_id <> to_id));
-- طلب واحد بس بين أي شخصين
create unique index if not exists friendships_pair on friendships (least(from_id, to_id), greatest(from_id, to_id));
alter table friendships enable row level security;
revoke all on friendships from anon, authenticated;
grant select, delete on friendships to authenticated;
grant insert (to_id) on friendships to authenticated;
grant update (accepted) on friendships to authenticated;
drop policy if exists "read own friendships" on friendships;
create policy "read own friendships" on friendships for select to authenticated
  using (auth.uid() in (from_id, to_id));
drop policy if exists "send friend request" on friendships;
create policy "send friend request" on friendships for insert to authenticated
  with check (from_id = auth.uid());
drop policy if exists "accept friend request" on friendships;
create policy "accept friend request" on friendships for update to authenticated
  using (to_id = auth.uid()) with check (to_id = auth.uid());
drop policy if exists "remove friendship" on friendships;
create policy "remove friendship" on friendships for delete to authenticated
  using (auth.uid() in (from_id, to_id));

create or replace function private.on_friend()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  if tg_op = 'INSERT' then
    if exists (select 1 from public.blocks b where (b.blocker_id = new.from_id and b.blocked_id = new.to_id)
        or (b.blocker_id = new.to_id and b.blocked_id = new.from_id)) then
      raise exception 'ما تكدر تضيف هذا المستخدم';
    end if;
    perform private.notify(new.to_id, new.from_id, 'friend_request', null, null, null);
  elsif new.accepted and not old.accepted then
    perform private.notify(new.from_id, new.to_id, 'friend_accept', null, null, null);
  end if;
  return new;
end $$;
drop trigger if exists friend_event on friendships;
create trigger friend_event after insert or update on friendships
  for each row execute function private.on_friend();

-- الحظر يلغي الصداقة
create or replace function private.unfriend_on_block()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  delete from public.friendships f
   where (f.from_id = new.blocker_id and f.to_id = new.blocked_id)
      or (f.from_id = new.blocked_id and f.to_id = new.blocker_id);
  return new;
end $$;
drop trigger if exists unfriend_on_block on blocks;
create trigger unfriend_on_block after insert on blocks
  for each row execute function private.unfriend_on_block();

-- مشاهدات الستوري
create table if not exists story_views (
  story_id uuid not null references stories on delete cascade,
  viewer_id uuid not null default auth.uid() references profiles on delete cascade,
  created_at timestamptz not null default now(),
  primary key (story_id, viewer_id));
alter table story_views enable row level security;
revoke all on story_views from anon, authenticated;
grant select on story_views to authenticated;
grant insert (story_id) on story_views to authenticated;
drop policy if exists "add story view" on story_views;
create policy "add story view" on story_views for insert to authenticated
  with check (viewer_id = auth.uid()
    and exists (select 1 from stories s where s.id = story_id and s.user_id <> auth.uid()));
drop policy if exists "owner reads story views" on story_views;
create policy "owner reads story views" on story_views for select to authenticated
  using (exists (select 1 from stories s where s.id = story_id and s.user_id = auth.uid()));

notify pgrst, 'reload schema';
