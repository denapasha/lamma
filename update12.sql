-- لوحة المؤسس: شغّله مرة وحدة بـ SQL Editor (بعد ما انعمل جدول founders)

create or replace function public.is_founder()
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.founders f where f.user_id = auth.uid());
$$;

-- المحظورين من التطبيق: ما أحد يوصل للجدول إلا عن طريق الدوال
create table if not exists public.banned_users (
  user_id uuid primary key references auth.users on delete cascade,
  created_at timestamptz not null default now());
alter table public.banned_users enable row level security;
revoke all on public.banned_users from anon, authenticated;

create or replace function public.is_banned()
returns boolean language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.banned_users b where b.user_id = auth.uid());
$$;

-- المحظور ما يكدر ينشر ولا يعلق ولا يراسل
do $$
declare t text;
begin
  foreach t in array array['posts','comments','messages','stories','likes','comment_likes',
                           'story_reactions','friendships','groups','group_members'] loop
    execute format('drop policy if exists "banned cannot add" on public.%I', t);
    execute format('create policy "banned cannot add" on public.%I as restrictive for insert to authenticated with check (not public.is_banned())', t);
  end loop;
  foreach t in array array['posts','comments','profiles'] loop
    execute format('drop policy if exists "banned cannot edit" on public.%I', t);
    execute format('create policy "banned cannot edit" on public.%I as restrictive for update to authenticated using (not public.is_banned())', t);
  end loop;
end $$;

create or replace function public.founder_reports()
returns table (kind text, target text, body text, media text, video text,
               author uuid, author_name text, times bigint)
language sql stable security definer set search_path = '' as $$
  with r as (
    select case when x.post_id is not null then 'post'
                when x.comment_id is not null then 'comment'
                when x.story_id is not null then 'story'
                else 'message' end as kind,
           coalesce(x.post_id::text, x.comment_id::text, x.story_id::text, x.message_id::text) as target
    from public.reports x
  ), g as (
    select r.kind, r.target, count(*) as times from r where r.target is not null group by r.kind, r.target
  )
  select g.kind, g.target,
         coalesce(nullif(p.content, ''), nullif(c.content, ''), nullif(m.content, ''),
                  case when c.audio_path is not null or m.audio_path is not null then '🎤 بصمة صوتية' end),
         coalesce(p.image_url, s.media_url),
         p.video_url,
         a.id, a.name, g.times
  from g
  left join public.posts p on g.kind = 'post' and p.id::text = g.target
  left join public.comments c on g.kind = 'comment' and c.id::text = g.target
  left join public.stories s on g.kind = 'story' and s.id::text = g.target
  left join public.messages m on g.kind = 'message' and m.id::text = g.target
  left join public.profiles a on a.id = coalesce(p.user_id, c.user_id, s.user_id, m.sender_id)
  where public.is_founder()
  order by g.times desc;
$$;

create or replace function public.founder_dismiss(p_kind text, p_target text)
returns void language plpgsql security definer set search_path = '' as $$
begin
  if not public.is_founder() then raise exception 'للمؤسس فقط'; end if;
  delete from public.reports r where p_target = case p_kind
    when 'post' then r.post_id::text
    when 'comment' then r.comment_id::text
    when 'story' then r.story_id::text
    when 'message' then r.message_id::text end;
end $$;

create or replace function public.founder_delete(p_kind text, p_target text)
returns void language plpgsql security definer set search_path = '' as $$
begin
  if not public.is_founder() then raise exception 'للمؤسس فقط'; end if;
  perform public.founder_dismiss(p_kind, p_target);
  if p_kind = 'post' then delete from public.posts where id::text = p_target;
  elsif p_kind = 'comment' then delete from public.comments where id::text = p_target;
  elsif p_kind = 'story' then delete from public.stories where id::text = p_target;
  elsif p_kind = 'message' then delete from public.messages where id::text = p_target;
  end if;
end $$;

create or replace function public.founder_ban(p_user uuid, p_banned boolean)
returns void language plpgsql security definer set search_path = '' as $$
begin
  if not public.is_founder() then raise exception 'للمؤسس فقط'; end if;
  if p_banned then
    if exists (select 1 from public.founders f where f.user_id = p_user) then
      raise exception 'ما ينحظر المؤسس';
    end if;
    insert into public.banned_users (user_id) values (p_user) on conflict do nothing;
  else
    delete from public.banned_users where user_id = p_user;
  end if;
end $$;

create or replace function public.founder_banned()
returns table (id uuid, name text)
language sql stable security definer set search_path = '' as $$
  select b.user_id, p.name from public.banned_users b
  left join public.profiles p on p.id = b.user_id
  where public.is_founder() order by b.created_at desc;
$$;

revoke execute on function public.is_founder(), public.is_banned(), public.founder_reports(),
  public.founder_dismiss(text, text), public.founder_delete(text, text),
  public.founder_ban(uuid, boolean), public.founder_banned() from public, anon;
grant execute on function public.is_founder(), public.is_banned(), public.founder_reports(),
  public.founder_dismiss(text, text), public.founder_delete(text, text),
  public.founder_ban(uuid, boolean), public.founder_banned() to authenticated;

-- المؤسس يكدر يمسح صور وفيديوهات المحتوى المخالف
drop policy if exists "founder reads media" on storage.objects;
create policy "founder reads media" on storage.objects for select to authenticated
  using (bucket_id in ('images', 'videos') and public.is_founder());
drop policy if exists "founder removes media" on storage.objects;
create policy "founder removes media" on storage.objects for delete to authenticated
  using (bucket_id in ('images', 'videos') and public.is_founder());

notify pgrst, 'reload schema';
