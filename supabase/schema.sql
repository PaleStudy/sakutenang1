-- SakuTenang — Skema Database PostgreSQL Siap Supabase (Login ID & Password Tanpa Email)
-- Jalankan skrip ini di Supabase Dashboard -> SQL Editor -> New Query
-- Aman dijalankan ulang (idempotent) dan mendukung migrasi otomatis dari versi sebelumnya.

create extension if not exists pgcrypto with schema extensions;

-- 1. Tabel Akun & Sesi Khusus ID + Password (tanpa validasi email / SMTP)
create table if not exists public.app_accounts (
  id uuid primary key default gen_random_uuid(),
  username text not null unique,
  display_name text not null,
  password_hash text not null,
  created_at timestamptz not null default now()
);

create table if not exists public.app_sessions (
  token_hash text primary key,
  user_id uuid not null references public.app_accounts(id) on delete cascade,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);

-- 2. Tabel Data Keuangan (mempertahankan data lama jika sudah pernah dibuat)
create table if not exists public.profiles (
  id uuid primary key,
  username text unique,
  display_name text not null,
  created_at timestamptz not null default now()
);

create table if not exists public.wallets (
  id bigserial primary key,
  user_id uuid not null,
  name text not null,
  type text not null check (type in ('cash', 'bank', 'ewallet', 'investment')),
  initial_balance bigint not null default 0,
  is_liability boolean not null default false,
  color_token text not null default 'sky',
  created_at timestamptz not null default now()
);

create table if not exists public.savings_goals (
  id bigserial primary key,
  user_id uuid not null,
  name text not null,
  target_amount bigint not null check (target_amount > 0),
  deadline date not null,
  wallet_id bigint references public.wallets(id) on delete set null,
  color_token text not null default 'mint',
  created_at timestamptz not null default now()
);

create table if not exists public.transactions (
  id bigserial primary key,
  user_id uuid not null,
  type text not null check (type in ('income', 'expense', 'transfer')),
  amount bigint not null check (amount > 0),
  category text not null,
  wallet_id bigint not null references public.wallets(id) on delete cascade,
  to_wallet_id bigint references public.wallets(id) on delete set null,
  goal_id bigint references public.savings_goals(id) on delete set null,
  date date not null,
  note text not null default '',
  created_at timestamptz not null default now()
);

create table if not exists public.goal_deposits (
  id bigserial primary key,
  user_id uuid not null,
  goal_id bigint not null references public.savings_goals(id) on delete cascade,
  wallet_id bigint references public.wallets(id) on delete set null,
  transaction_id bigint references public.transactions(id) on delete set null,
  amount bigint not null check (amount > 0),
  date date not null,
  note text not null default '',
  created_at timestamptz not null default now()
);

create table if not exists public.budgets (
  id bigserial primary key,
  user_id uuid not null,
  category text not null,
  monthly_limit bigint not null check (monthly_limit >= 0),
  month_key text not null,
  created_at timestamptz not null default now(),
  unique (user_id, category, month_key)
);

create table if not exists public.recurring_bills (
  id bigserial primary key,
  user_id uuid not null,
  name text not null,
  amount bigint not null check (amount > 0),
  due_day integer not null check (due_day between 1 and 31),
  category text not null,
  wallet_id bigint references public.wallets(id) on delete set null,
  created_at timestamptz not null default now()
);

-- 3. Lepas FK lama ke auth.users (jika migrasi dari schema versi pertama)
do $$
declare
  rec record;
begin
  for rec in
    select con.conname, tbl.relname as table_name
    from pg_constraint con
    join pg_class tbl on tbl.oid = con.conrelid
    join pg_namespace ns on ns.oid = tbl.relnamespace
    join pg_class ref on ref.oid = con.confrelid
    join pg_namespace refns on refns.oid = ref.relnamespace
    where con.contype = 'f'
      and ns.nspname = 'public'
      and refns.nspname = 'auth'
      and ref.relname = 'users'
      and tbl.relname in (
        'profiles', 'wallets', 'savings_goals', 'transactions',
        'goal_deposits', 'budgets', 'recurring_bills'
      )
  loop
    execute format('alter table public.%I drop constraint if exists %I', rec.table_name, rec.conname);
  end loop;
end $$;

-- 4. Index untuk performa query cepat
create index if not exists idx_app_sessions_user on public.app_sessions(user_id);
create index if not exists idx_transactions_user_date on public.transactions(user_id, date desc);
create index if not exists idx_budgets_user_month on public.budgets(user_id, month_key);
create index if not exists idx_goal_deposits_goal on public.goal_deposits(goal_id, date desc);

-- 5. Aktifkan RLS pada semua tabel (akses publik langsung diblokir, semua operasi melalui RPC aman)
alter table public.app_accounts enable row level security;
alter table public.app_sessions enable row level security;
alter table public.profiles enable row level security;
alter table public.wallets enable row level security;
alter table public.savings_goals enable row level security;
alter table public.transactions enable row level security;
alter table public.goal_deposits enable row level security;
alter table public.budgets enable row level security;
alter table public.recurring_bills enable row level security;

revoke all on public.app_accounts from public, anon, authenticated;
revoke all on public.app_sessions from public, anon, authenticated;
revoke all on public.profiles from public, anon, authenticated;
revoke all on public.wallets from public, anon, authenticated;
revoke all on public.savings_goals from public, anon, authenticated;
revoke all on public.transactions from public, anon, authenticated;
revoke all on public.goal_deposits from public, anon, authenticated;
revoke all on public.budgets from public, anon, authenticated;
revoke all on public.recurring_bills from public, anon, authenticated;

-- 6. Helper internal (tidak bisa dipanggil langsung dari browser)
create or replace function public.sakutenang_uid_from_token(p_token text)
returns uuid
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_hash text;
  v_uid uuid;
begin
  if p_token is null or length(trim(p_token)) < 16 then
    return null;
  end if;

  v_hash := encode(extensions.digest(p_token, 'sha256'), 'hex');
  select s.user_id into v_uid
  from public.app_sessions s
  where s.token_hash = v_hash
    and s.expires_at > now()
  limit 1;

  return v_uid;
end;
$$;

revoke all on function public.sakutenang_uid_from_token(text) from public, anon, authenticated;

create or replace function public.sakutenang_month_date(p_offset int, p_day int)
returns date
language plpgsql
stable
set search_path = public
as $$
declare
  v_base date;
  v_max int;
begin
  v_base := (date_trunc('month', current_date)::date + make_interval(months => p_offset))::date;
  v_max := extract(day from (v_base + interval '1 month' - interval '1 day'))::int;
  return make_date(extract(year from v_base)::int, extract(month from v_base)::int, least(greatest(p_day, 1), v_max));
end;
$$;

revoke all on function public.sakutenang_month_date(int, int) from public, anon, authenticated;

create or replace function public.sakutenang_seed_demo_internal(p_user_id uuid, p_force boolean default false)
returns void
language plpgsql
security definer
set search_path = public
as $$
declare
  v_exists boolean;
  v_month_key text := to_char(current_date, 'YYYY-MM');
  v_day int := extract(day from current_date)::int;
  v_cash_id bigint;
  v_bank_id bigint;
  v_ewallet_id bigint;
  v_deposit_id bigint;
  v_emergency_id bigint;
  v_japan_id bigint;
  v_laptop_id bigint;
  v_latest_tx_id bigint;
begin
  select exists(select 1 from public.wallets where user_id = p_user_id) into v_exists;
  if v_exists and not p_force then
    return;
  end if;

  if p_force then
    delete from public.goal_deposits where user_id = p_user_id;
    delete from public.transactions where user_id = p_user_id;
    delete from public.recurring_bills where user_id = p_user_id;
    delete from public.budgets where user_id = p_user_id;
    delete from public.savings_goals where user_id = p_user_id;
    delete from public.wallets where user_id = p_user_id;
  end if;

  insert into public.wallets (user_id, name, type, initial_balance, is_liability, color_token)
  values (p_user_id, 'Kas Tunai', 'cash', 850000, false, 'sky') returning id into v_cash_id;

  insert into public.wallets (user_id, name, type, initial_balance, is_liability, color_token)
  values (p_user_id, 'Bank BCA Utama', 'bank', 12400000, false, 'teal') returning id into v_bank_id;

  insert into public.wallets (user_id, name, type, initial_balance, is_liability, color_token)
  values (p_user_id, 'GoPay & OVO', 'ewallet', 1450000, false, 'mint') returning id into v_ewallet_id;

  insert into public.wallets (user_id, name, type, initial_balance, is_liability, color_token)
  values (p_user_id, 'Deposito Terkunci', 'investment', 22000000, false, 'slate') returning id into v_deposit_id;

  insert into public.savings_goals (user_id, name, target_amount, deadline, wallet_id, color_token)
  values (p_user_id, 'Dana Darurat', 30000000, public.sakutenang_month_date(10, 15), v_deposit_id, 'mint')
  returning id into v_emergency_id;

  insert into public.savings_goals (user_id, name, target_amount, deadline, wallet_id, color_token)
  values (p_user_id, 'Liburan ke Jepang', 18000000, public.sakutenang_month_date(8, 20), v_bank_id, 'sky')
  returning id into v_japan_id;

  insert into public.savings_goals (user_id, name, target_amount, deadline, wallet_id, color_token)
  values (p_user_id, 'Upgrade Laptop Kerja', 15000000, public.sakutenang_month_date(5, 10), v_deposit_id, 'teal')
  returning id into v_laptop_id;

  insert into public.transactions (user_id, type, amount, category, wallet_id, to_wallet_id, goal_id, date, note) values
    (p_user_id, 'income', 11500000, 'Gaji', v_bank_id, null, null, public.sakutenang_month_date(0, least(1, v_day)), 'Gaji bulanan perusahaan'),
    (p_user_id, 'income', 2400000, 'Freelance', v_bank_id, null, null, public.sakutenang_month_date(0, least(5, v_day)), 'Proyek desain UI klien Bandung'),
    (p_user_id, 'expense', 1150000, 'Tagihan', v_bank_id, null, null, public.sakutenang_month_date(0, least(3, v_day)), 'Sewa kamar & iuran lingkungan'),
    (p_user_id, 'expense', 920000, 'Makan & Minum', v_ewallet_id, null, null, public.sakutenang_month_date(0, least(4, v_day)), 'Belanja bahan masakan mingguan'),
    (p_user_id, 'transfer', 1000000, 'Transfer', v_bank_id, v_ewallet_id, null, public.sakutenang_month_date(0, least(6, v_day)), 'Isi ulang saldo GoPay & OVO'),
    (p_user_id, 'expense', 540000, 'Transportasi', v_ewallet_id, null, null, public.sakutenang_month_date(0, greatest(1, least(v_day, v_day - 10))), 'BBM & langganan komuter'),
    (p_user_id, 'expense', 760000, 'Belanja', v_bank_id, null, null, public.sakutenang_month_date(0, greatest(1, least(v_day, v_day - 7))), 'Perlengkapan rumah & meja kerja'),
    (p_user_id, 'expense', 860000, 'Hiburan', v_ewallet_id, null, null, public.sakutenang_month_date(0, greatest(1, least(v_day, v_day - 4))), 'Konser akhir pekan & kopi bersama teman'),
    (p_user_id, 'expense', 1180000, 'Makan & Minum', v_cash_id, null, null, public.sakutenang_month_date(0, greatest(1, least(v_day, v_day - 2))), 'Makan siang kantor & makan keluarga'),
    (p_user_id, 'income', 11500000, 'Gaji', v_bank_id, null, null, public.sakutenang_month_date(-1, 1), 'Gaji bulan lalu'),
    (p_user_id, 'expense', 6450000, 'Makan & Minum', v_bank_id, null, null, public.sakutenang_month_date(-1, 14), 'Total kebutuhan bulanan'),
    (p_user_id, 'income', 12200000, 'Gaji', v_bank_id, null, null, public.sakutenang_month_date(-2, 1), 'Gaji & bonus proyek'),
    (p_user_id, 'expense', 5890000, 'Tagihan', v_bank_id, null, null, public.sakutenang_month_date(-2, 18), 'Kebutuhan rutin & tagihan'),
    (p_user_id, 'income', 11500000, 'Gaji', v_bank_id, null, null, public.sakutenang_month_date(-3, 1), 'Gaji bulanan'),
    (p_user_id, 'expense', 7100000, 'Belanja', v_bank_id, null, null, public.sakutenang_month_date(-3, 16), 'Kebutuhan rumah tangga & servis motor'),
    (p_user_id, 'income', 10900000, 'Gaji', v_bank_id, null, null, public.sakutenang_month_date(-4, 1), 'Gaji bulanan'),
    (p_user_id, 'expense', 5300000, 'Makan & Minum', v_ewallet_id, null, null, public.sakutenang_month_date(-4, 12), 'Pengeluaran harian bulanan'),
    (p_user_id, 'income', 11200000, 'Gaji', v_bank_id, null, null, public.sakutenang_month_date(-5, 1), 'Gaji bulanan'),
    (p_user_id, 'expense', 6050000, 'Transportasi', v_bank_id, null, null, public.sakutenang_month_date(-5, 20), 'Pengeluaran rutin & transportasi');

  insert into public.transactions (user_id, type, amount, category, wallet_id, to_wallet_id, goal_id, date, note)
  values (p_user_id, 'transfer', 2500000, 'Tabungan', v_bank_id, v_deposit_id, v_emergency_id, public.sakutenang_month_date(0, greatest(1, v_day - 1)), 'Setoran rutin Dana Darurat')
  returning id into v_latest_tx_id;

  insert into public.goal_deposits (user_id, goal_id, wallet_id, transaction_id, amount, date, note) values
    (p_user_id, v_emergency_id, v_deposit_id, null, 8500000, public.sakutenang_month_date(-2, 25), 'Saldo awal dana darurat'),
    (p_user_id, v_emergency_id, v_deposit_id, null, 3500000, public.sakutenang_month_date(-1, 25), 'Alokasi akhir bulan lalu'),
    (p_user_id, v_emergency_id, v_deposit_id, v_latest_tx_id, 2500000, current_date - 1, 'Setoran rutin Dana Darurat'),
    (p_user_id, v_japan_id, v_bank_id, null, 4200000, public.sakutenang_month_date(-2, 10), 'Bonus tengah tahun'),
    (p_user_id, v_japan_id, v_bank_id, null, 2200000, public.sakutenang_month_date(-1, 10), 'Tabungan tiket pesawat'),
    (p_user_id, v_laptop_id, v_deposit_id, null, 6800000, public.sakutenang_month_date(-2, 5), 'Tabungan awal alat kerja'),
    (p_user_id, v_laptop_id, v_deposit_id, null, 2500000, public.sakutenang_month_date(-1, 5), 'Pendapatan proyek freelance');

  insert into public.budgets (user_id, category, monthly_limit, month_key) values
    (p_user_id, 'Makan & Minum', 2500000, v_month_key),
    (p_user_id, 'Transportasi', 900000, v_month_key),
    (p_user_id, 'Tagihan', 1800000, v_month_key),
    (p_user_id, 'Belanja', 1200000, v_month_key),
    (p_user_id, 'Hiburan', 800000, v_month_key)
  on conflict (user_id, category, month_key) do nothing;

  insert into public.recurring_bills (user_id, name, amount, due_day, category, wallet_id) values
    (p_user_id, 'Internet Rumah (IndiHome)', 375000, extract(day from (current_date + 3))::int, 'Tagihan', v_bank_id),
    (p_user_id, 'Listrik & Air (PLN / PDAM)', 520000, extract(day from (current_date + 6))::int, 'Tagihan', v_bank_id),
    (p_user_id, 'Langganan Cloud & Musik', 149000, extract(day from (current_date + 14))::int, 'Hiburan', v_ewallet_id);
end;
$$;

revoke all on function public.sakutenang_seed_demo_internal(uuid, boolean) from public, anon, authenticated;

-- 7. RPC Autentikasi ID & Password (bcrypt + token sesi acak ter-hash SHA-256)
create or replace function public.sakutenang_register(
  p_username text,
  p_password text,
  p_display_name text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_username text := lower(trim(coalesce(p_username, '')));
  v_name text := trim(coalesce(p_display_name, ''));
  v_uid uuid;
  v_token text;
  v_hash text;
begin
  if length(v_username) < 3 or length(v_username) > 40 then
    raise exception 'ID Login harus 3–40 karakter.';
  end if;
  if v_username !~ '^[a-z0-9._-]+$' then
    raise exception 'ID Login hanya boleh berisi huruf, angka, titik, garis bawah, atau strip (tanpa spasi).';
  end if;
  if length(coalesce(p_password, '')) < 6 then
    raise exception 'Password minimal 6 karakter.';
  end if;
  if exists(select 1 from public.app_accounts where username = v_username) then
    raise exception 'ID login sudah terdaftar. Silakan gunakan tab Masuk atau pilih ID lain.';
  end if;

  if v_name = '' then
    v_name := trim(p_username);
  end if;

  insert into public.app_accounts (username, display_name, password_hash)
  values (v_username, v_name, extensions.crypt(p_password, extensions.gen_salt('bf')))
  returning id into v_uid;

  insert into public.profiles (id, username, display_name)
  values (v_uid, v_username, v_name)
  on conflict (id) do update set username = excluded.username, display_name = excluded.display_name;

  perform public.sakutenang_seed_demo_internal(v_uid, false);

  v_token := 'st_' || encode(extensions.gen_random_bytes(32), 'hex');
  v_hash := encode(extensions.digest(v_token, 'sha256'), 'hex');
  insert into public.app_sessions (token_hash, user_id, expires_at)
  values (v_hash, v_uid, now() + interval '30 days');

  return jsonb_build_object(
    'token', v_token,
    'user', jsonb_build_object(
      'uid', v_uid,
      'username', v_username,
      'displayName', v_name,
      'authProvider', 'password'
    )
  );
end;
$$;

create or replace function public.sakutenang_login(p_username text, p_password text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_username text := lower(trim(coalesce(p_username, '')));
  v_acc public.app_accounts%rowtype;
  v_token text;
  v_hash text;
begin
  if v_username = '' or coalesce(p_password, '') = '' then
    raise exception 'ID login dan password wajib diisi.';
  end if;

  select * into v_acc from public.app_accounts where username = v_username limit 1;
  if not found or extensions.crypt(p_password, v_acc.password_hash) <> v_acc.password_hash then
    raise exception 'ID login atau password salah.';
  end if;

  perform public.sakutenang_seed_demo_internal(v_acc.id, false);

  v_token := 'st_' || encode(extensions.gen_random_bytes(32), 'hex');
  v_hash := encode(extensions.digest(v_token, 'sha256'), 'hex');
  insert into public.app_sessions (token_hash, user_id, expires_at)
  values (v_hash, v_acc.id, now() + interval '30 days');

  return jsonb_build_object(
    'token', v_token,
    'user', jsonb_build_object(
      'uid', v_acc.id,
      'username', v_acc.username,
      'displayName', v_acc.display_name,
      'authProvider', 'password'
    )
  );
end;
$$;

create or replace function public.sakutenang_logout(p_token text)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  if p_token is not null and length(trim(p_token)) > 0 then
    delete from public.app_sessions where token_hash = encode(extensions.digest(p_token, 'sha256'), 'hex');
  end if;
end;
$$;

create or replace function public.sakutenang_me(p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_uid uuid := public.sakutenang_uid_from_token(p_token);
  v_acc public.app_accounts%rowtype;
begin
  if v_uid is null then
    return null;
  end if;

  select * into v_acc from public.app_accounts where id = v_uid limit 1;
  if not found then
    return null;
  end if;

  return jsonb_build_object(
    'uid', v_acc.id,
    'username', v_acc.username,
    'displayName', v_acc.display_name,
    'authProvider', 'password'
  );
end;
$$;

-- 8. RPC Baca & Kelola Data Keuangan (selalu memverifikasi sesi & kepemilikan data)
create or replace function public.sakutenang_get_data(p_token text, p_month_key text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_uid uuid := public.sakutenang_uid_from_token(p_token);
begin
  if v_uid is null then
    raise exception 'Sesi berakhir. Silakan masuk kembali.';
  end if;

  perform public.sakutenang_seed_demo_internal(v_uid, false);

  return jsonb_build_object(
    'wallets', coalesce((
      select jsonb_agg(row_to_json(w) order by w.id asc)
      from (select id, name, type, initial_balance, is_liability, color_token from public.wallets where user_id = v_uid) w
    ), '[]'::jsonb),
    'transactions', coalesce((
      select jsonb_agg(row_to_json(t) order by t.date desc, t.id desc)
      from (select id, type, amount, category, wallet_id, to_wallet_id, goal_id, date, note from public.transactions where user_id = v_uid) t
    ), '[]'::jsonb),
    'goals', coalesce((
      select jsonb_agg(row_to_json(g) order by g.id asc)
      from (select id, name, target_amount, deadline, wallet_id, color_token from public.savings_goals where user_id = v_uid) g
    ), '[]'::jsonb),
    'deposits', coalesce((
      select jsonb_agg(row_to_json(d) order by d.date desc, d.id desc)
      from (select id, goal_id, wallet_id, transaction_id, amount, date, note from public.goal_deposits where user_id = v_uid) d
    ), '[]'::jsonb),
    'budgets', coalesce((
      select jsonb_agg(row_to_json(b) order by b.id asc)
      from (select id, category, monthly_limit, month_key from public.budgets where user_id = v_uid and month_key = p_month_key) b
    ), '[]'::jsonb),
    'bills', coalesce((
      select jsonb_agg(row_to_json(rb) order by rb.due_day asc)
      from (select id, name, amount, due_day, category, wallet_id from public.recurring_bills where user_id = v_uid) rb
    ), '[]'::jsonb)
  );
end;
$$;

create or replace function public.sakutenang_reset_demo(p_token text)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_uid uuid := public.sakutenang_uid_from_token(p_token);
begin
  if v_uid is null then
    raise exception 'Sesi berakhir. Silakan masuk kembali.';
  end if;
  perform public.sakutenang_seed_demo_internal(v_uid, true);
end;
$$;

create or replace function public.sakutenang_save_wallet(
  p_token text,
  p_id bigint,
  p_name text,
  p_type text,
  p_initial_balance bigint,
  p_is_liability boolean,
  p_color_token text
)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_uid uuid := public.sakutenang_uid_from_token(p_token);
begin
  if v_uid is null then
    raise exception 'Sesi berakhir. Silakan masuk kembali.';
  end if;
  if p_id is not null then
    update public.wallets
    set name = trim(p_name),
        type = p_type,
        initial_balance = coalesce(p_initial_balance, 0),
        is_liability = coalesce(p_is_liability, false),
        color_token = coalesce(p_color_token, 'sky')
    where id = p_id and user_id = v_uid;
  else
    insert into public.wallets (user_id, name, type, initial_balance, is_liability, color_token)
    values (v_uid, trim(p_name), p_type, coalesce(p_initial_balance, 0), coalesce(p_is_liability, false), coalesce(p_color_token, 'sky'));
  end if;
end;
$$;

create or replace function public.sakutenang_delete_wallet(p_token text, p_id bigint)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_uid uuid := public.sakutenang_uid_from_token(p_token);
begin
  if v_uid is null then
    raise exception 'Sesi berakhir. Silakan masuk kembali.';
  end if;
  delete from public.wallets where id = p_id and user_id = v_uid;
end;
$$;

create or replace function public.sakutenang_save_transaction(
  p_token text,
  p_id bigint,
  p_type text,
  p_amount bigint,
  p_category text,
  p_wallet_id bigint,
  p_to_wallet_id bigint,
  p_date date,
  p_note text
)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_uid uuid := public.sakutenang_uid_from_token(p_token);
  v_cat text := case when p_type = 'transfer' then 'Transfer' else p_category end;
  v_to bigint := case when p_type = 'transfer' then p_to_wallet_id else null end;
begin
  if v_uid is null then
    raise exception 'Sesi berakhir. Silakan masuk kembali.';
  end if;
  if not exists(select 1 from public.wallets where id = p_wallet_id and user_id = v_uid) then
    raise exception 'Dompet sumber tidak ditemukan.';
  end if;
  if v_to is not null and not exists(select 1 from public.wallets where id = v_to and user_id = v_uid) then
    raise exception 'Dompet tujuan tidak ditemukan.';
  end if;

  if p_id is not null then
    update public.transactions
    set type = p_type,
        amount = p_amount,
        category = v_cat,
        wallet_id = p_wallet_id,
        to_wallet_id = v_to,
        date = p_date,
        note = coalesce(p_note, '')
    where id = p_id and user_id = v_uid;
  else
    insert into public.transactions (user_id, type, amount, category, wallet_id, to_wallet_id, date, note)
    values (v_uid, p_type, p_amount, v_cat, p_wallet_id, v_to, p_date, coalesce(p_note, ''));
  end if;
end;
$$;

create or replace function public.sakutenang_delete_transaction(p_token text, p_id bigint)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_uid uuid := public.sakutenang_uid_from_token(p_token);
begin
  if v_uid is null then
    raise exception 'Sesi berakhir. Silakan masuk kembali.';
  end if;
  delete from public.transactions where id = p_id and user_id = v_uid;
end;
$$;

create or replace function public.sakutenang_create_goal(
  p_token text,
  p_name text,
  p_target_amount bigint,
  p_deadline date,
  p_wallet_id bigint,
  p_color_token text
)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_uid uuid := public.sakutenang_uid_from_token(p_token);
begin
  if v_uid is null then
    raise exception 'Sesi berakhir. Silakan masuk kembali.';
  end if;
  if p_wallet_id is not null and not exists(select 1 from public.wallets where id = p_wallet_id and user_id = v_uid) then
    raise exception 'Dompet target tidak ditemukan.';
  end if;
  insert into public.savings_goals (user_id, name, target_amount, deadline, wallet_id, color_token)
  values (v_uid, trim(p_name), p_target_amount, p_deadline, p_wallet_id, coalesce(p_color_token, 'mint'));
end;
$$;

create or replace function public.sakutenang_delete_goal(p_token text, p_id bigint)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_uid uuid := public.sakutenang_uid_from_token(p_token);
begin
  if v_uid is null then
    raise exception 'Sesi berakhir. Silakan masuk kembali.';
  end if;
  delete from public.savings_goals where id = p_id and user_id = v_uid;
end;
$$;

create or replace function public.sakutenang_deposit_goal(
  p_token text,
  p_goal_id bigint,
  p_amount bigint,
  p_date date,
  p_source_wallet_id bigint,
  p_record_transfer boolean,
  p_note text
)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_uid uuid := public.sakutenang_uid_from_token(p_token);
  v_goal public.savings_goals%rowtype;
  v_tx_id bigint := null;
  v_note text;
begin
  if v_uid is null then
    raise exception 'Sesi berakhir. Silakan masuk kembali.';
  end if;

  select * into v_goal from public.savings_goals where id = p_goal_id and user_id = v_uid limit 1;
  if not found then
    raise exception 'Target tabungan tidak ditemukan.';
  end if;

  v_note := case when trim(coalesce(p_note, '')) = '' then 'Setoran ke ' || v_goal.name else trim(p_note) end;

  if p_record_transfer
     and p_source_wallet_id is not null
     and v_goal.wallet_id is not null
     and p_source_wallet_id <> v_goal.wallet_id
     and exists(select 1 from public.wallets where id = p_source_wallet_id and user_id = v_uid) then
    insert into public.transactions (user_id, type, amount, category, wallet_id, to_wallet_id, goal_id, date, note)
    values (v_uid, 'transfer', p_amount, 'Tabungan', p_source_wallet_id, v_goal.wallet_id, v_goal.id, p_date, v_note)
    returning id into v_tx_id;
  end if;

  insert into public.goal_deposits (user_id, goal_id, wallet_id, transaction_id, amount, date, note)
  values (v_uid, v_goal.id, coalesce(v_goal.wallet_id, p_source_wallet_id), v_tx_id, p_amount, p_date, v_note);
end;
$$;

create or replace function public.sakutenang_save_budget(
  p_token text,
  p_category text,
  p_monthly_limit bigint,
  p_month_key text
)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_uid uuid := public.sakutenang_uid_from_token(p_token);
begin
  if v_uid is null then
    raise exception 'Sesi berakhir. Silakan masuk kembali.';
  end if;
  insert into public.budgets (user_id, category, monthly_limit, month_key)
  values (v_uid, p_category, p_monthly_limit, p_month_key)
  on conflict (user_id, category, month_key)
  do update set monthly_limit = excluded.monthly_limit;
end;
$$;

create or replace function public.sakutenang_create_bill(
  p_token text,
  p_name text,
  p_amount bigint,
  p_due_day int,
  p_category text,
  p_wallet_id bigint
)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_uid uuid := public.sakutenang_uid_from_token(p_token);
begin
  if v_uid is null then
    raise exception 'Sesi berakhir. Silakan masuk kembali.';
  end if;
  if p_wallet_id is not null and not exists(select 1 from public.wallets where id = p_wallet_id and user_id = v_uid) then
    raise exception 'Dompet tagihan tidak ditemukan.';
  end if;
  insert into public.recurring_bills (user_id, name, amount, due_day, category, wallet_id)
  values (v_uid, trim(p_name), p_amount, p_due_day, p_category, p_wallet_id);
end;
$$;

create or replace function public.sakutenang_delete_bill(p_token text, p_id bigint)
returns void
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_uid uuid := public.sakutenang_uid_from_token(p_token);
begin
  if v_uid is null then
    raise exception 'Sesi berakhir. Silakan masuk kembali.';
  end if;
  delete from public.recurring_bills where id = p_id and user_id = v_uid;
end;
$$;

-- Izinkan pemanggilan RPC publik melalui Supabase anon key
grant execute on function public.sakutenang_register(text, text, text) to anon, authenticated;
grant execute on function public.sakutenang_login(text, text) to anon, authenticated;
grant execute on function public.sakutenang_logout(text) to anon, authenticated;
grant execute on function public.sakutenang_me(text) to anon, authenticated;
grant execute on function public.sakutenang_get_data(text, text) to anon, authenticated;
grant execute on function public.sakutenang_reset_demo(text) to anon, authenticated;
grant execute on function public.sakutenang_save_wallet(text, bigint, text, text, bigint, boolean, text) to anon, authenticated;
grant execute on function public.sakutenang_delete_wallet(text, bigint) to anon, authenticated;
grant execute on function public.sakutenang_save_transaction(text, bigint, text, bigint, text, bigint, bigint, date, text) to anon, authenticated;
grant execute on function public.sakutenang_delete_transaction(text, bigint) to anon, authenticated;
grant execute on function public.sakutenang_create_goal(text, text, bigint, date, bigint, text) to anon, authenticated;
grant execute on function public.sakutenang_delete_goal(text, bigint) to anon, authenticated;
grant execute on function public.sakutenang_deposit_goal(text, bigint, bigint, date, bigint, boolean, text) to anon, authenticated;
grant execute on function public.sakutenang_save_budget(text, text, bigint, text) to anon, authenticated;
grant execute on function public.sakutenang_create_bill(text, text, bigint, int, text, bigint) to anon, authenticated;
grant execute on function public.sakutenang_delete_bill(text, bigint) to anon, authenticated;
