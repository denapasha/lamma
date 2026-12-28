alter table comments add column if not exists parent_id uuid;
alter table comments drop constraint if exists comments_parent_fk;
alter table comments drop constraint if exists comments_id_post_key;
alter table comments add constraint comments_id_post_key unique (id, post_id);
alter table comments add constraint comments_parent_fk
  foreign key (parent_id, post_id) references comments (id, post_id) on delete cascade;
grant insert (parent_id) on comments to authenticated;

create table if not exists comment_likes (
  comment_id uuid references comments on delete cascade,
  user_id uuid default auth.uid() references profiles on delete cascade,
  primary key (comment_id, user_id));
alter table comment_likes enable row level security;
revoke all on comment_likes from anon, authenticated;
grant select, delete on comment_likes to authenticated;
grant insert (comment_id) on comment_likes to authenticated;
drop policy if exists "read comment likes" on comment_likes;
create policy "read comment likes" on comment_likes for select to authenticated
  using (exists (select 1 from comments c where c.id = comment_id));
drop policy if exists "add comment like" on comment_likes;
create policy "add comment like" on comment_likes for insert to authenticated
  with check (user_id = auth.uid() and exists (select 1 from comments c where c.id = comment_id));
drop policy if exists "remove comment like" on comment_likes;
create policy "remove comment like" on comment_likes for delete to authenticated
  using (user_id = auth.uid());

create table if not exists notifications (
  id bigint generated always as identity primary key,
  user_id uuid not null references profiles on delete cascade,
  actor_id uuid not null references profiles on delete cascade,
  type text not null,
  post_id uuid references posts on delete cascade,
  comment_id uuid references comments on delete cascade,
  story_id uuid references stories on delete cascade,
  read boolean not null default false,
  created_at timestamptz not null default now());
create index if not exists notifications_user on notifications (user_id, created_at desc);
alter table notifications enable row level security;
revoke all on notifications from anon, authenticated;
grant select, delete on notifications to authenticated;
grant update (read) on notifications to authenticated;
drop policy if exists "read own notifications" on notifications;
create policy "read own notifications" on notifications for select to authenticated
  using (user_id = auth.uid());
drop policy if exists "update own notifications" on notifications;
create policy "update own notifications" on notifications for update to authenticated
  using (user_id = auth.uid()) with check (user_id = auth.uid());
drop policy if exists "delete own notifications" on notifications;
create policy "delete own notifications" on notifications for delete to authenticated
  using (user_id = auth.uid());

create or replace function private.notify(to_id uuid, from_id uuid, kind text, p uuid, c uuid, s uuid)
returns void language plpgsql security definer set search_path = '' as $$
begin
  if to_id is null or to_id = from_id then return; end if;
  if exists (select 1 from public.blocks b where (b.blocker_id = to_id and b.blocked_id = from_id)
      or (b.blocker_id = from_id and b.blocked_id = to_id)) then return; end if;
  delete from public.notifications n where n.user_id = to_id and n.actor_id = from_id and n.type = kind
    and not n.read and n.post_id is not distinct from p and n.comment_id is not distinct from c
    and n.story_id is not distinct from s;
  insert into public.notifications (user_id, actor_id, type, post_id, comment_id, story_id)
    values (to_id, from_id, kind, p, c, s);
end $$;

create or replace function private.mentioned(body text)
returns setof uuid language sql stable security definer set search_path = '' as $$
  select distinct pr.id
  from regexp_matches(coalesce(body, ''), '(?:^|\s)@([^\s@,()%]{1,50})', 'g') m
  join public.profiles pr on lower(pr.username) = lower(rtrim(m[1], '.!?؟،؛:'));
$$;

create or replace function private.on_event()
returns trigger language plpgsql security definer set search_path = '' as $$
declare owner_id uuid; parent_owner uuid; who uuid;
begin
  if tg_table_name = 'messages' then
    perform private.notify(new.receiver_id, new.sender_id, 'message', null, null, null);
  elsif tg_table_name = 'posts' then
    for who in select * from private.mentioned(new.content) loop
      perform private.notify(who, new.user_id, 'mention', new.id, null, null);
    end loop;
  elsif tg_table_name = 'comments' then
    select user_id into owner_id from public.posts where id = new.post_id;
    select user_id into parent_owner from public.comments where id = new.parent_id;
    perform private.notify(parent_owner, new.user_id, 'reply', new.post_id, new.id, null);
    for who in select * from private.mentioned(new.content) loop
      if who is distinct from parent_owner then
        perform private.notify(who, new.user_id, 'mention', new.post_id, new.id, null);
      end if;
    end loop;
    if owner_id is distinct from parent_owner
       and not exists (select 1 from private.mentioned(new.content) x where x = owner_id) then
      perform private.notify(owner_id, new.user_id, 'comment', new.post_id, new.id, null);
    end if;
  elsif tg_table_name = 'likes' then
    select user_id into owner_id from public.posts where id = new.post_id;
    perform private.notify(owner_id, new.user_id, 'post_like', new.post_id, null, null);
  elsif tg_table_name = 'comment_likes' then
    select user_id, post_id into owner_id, who from public.comments where id = new.comment_id;
    perform private.notify(owner_id, new.user_id, 'comment_like', who, new.comment_id, null);
  elsif tg_table_name = 'story_reactions' then
    select user_id into owner_id from public.stories where id = new.story_id;
    perform private.notify(owner_id, new.user_id, 'story_like', null, null, new.story_id);
  end if;
  return new;
end $$;
revoke execute on function private.notify(uuid, uuid, text, uuid, uuid, uuid) from public, anon, authenticated;
revoke execute on function private.mentioned(text) from public, anon, authenticated;

do $$
declare t text;
begin
  foreach t in array array['messages','posts','comments','likes','comment_likes','story_reactions'] loop
    execute format('drop trigger if exists notify_event on public.%I', t);
    execute format('create trigger notify_event after insert on public.%I for each row execute function private.on_event()', t);
  end loop;
end $$;
notify pgrst, 'reload schema';
