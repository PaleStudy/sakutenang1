-- SakuTenang — Skema Database PostgreSQL Siap Supabase
-- Jalankan skrip ini di Supabase Dashboard -> SQL Editor -> New Query

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  username text unique,
  display_name text not null,
  created_at timestamptz not null default now()
);

create table if not exists public.wallets (
  id bigserial primary key,
  user_id uuid not null references auth.users(id) on delete cascade,
  name text not null,
  type text not null check (type in ('cash', 'bank', 'ewallet', 'investment')),
  initial_balance bigint not null default 0,
  is_liability boolean not null default false,
  color_token text not null default 'sky',
  created_at timestamptz not null default now()
);

create table if not exists public.savings_goals (
  id bigserial primary key,
  user_id uuid not null references auth.users(id) on delete cascade,
  name text not null,
  target_amount bigint not null check (target_amount > 0),
  deadline date not null,
  wallet_id bigint references public.wallets(id) on delete set null,
  color_token text not null default 'mint',
  created_at timestamptz not null default now()
);

create table if not exists public.transactions (
  id bigserial primary key,
  user_id uuid not null references auth.users(id) on delete cascade,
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
  user_id uuid not null references auth.users(id) on delete cascade,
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
  user_id uuid not null references auth.users(id) on delete cascade,
  category text not null,
  monthly_limit bigint not null check (monthly_limit >= 0),
  month_key text not null,
  created_at timestamptz not null default now(),
  unique (user_id, category, month_key)
);

create table if not exists public.recurring_bills (
  id bigserial primary key,
  user_id uuid not null references auth.users(id) on delete cascade,
  name text not null,
  amount bigint not null check (amount > 0),
  due_day integer not null check (due_day between 1 and 31),
  category text not null,
  wallet_id bigint references public.wallets(id) on delete set null,
  created_at timestamptz not null default now()
);

-- Index untuk performa query cepat
create index if not exists idx_transactions_user_date on public.transactions(user_id, date desc);
create index if not exists idx_budgets_user_month on public.budgets(user_id, month_key);
create index if not exists idx_goal_deposits_goal on public.goal_deposits(goal_id, date desc);

-- Aktifkan Row Level Security (RLS) pada semua tabel
alter table public.profiles enable row level security;
alter table public.wallets enable row level security;
alter table public.savings_goals enable row level security;
alter table public.transactions enable row level security;
alter table public.goal_deposits enable row level security;
alter table public.budgets enable row level security;
alter table public.recurring_bills enable row level security;

-- Kebijakan akses: setiap pengguna hanya dapat membaca & mengubah datanya sendiri
drop policy if exists "Users manage own profile" on public.profiles;
create policy "Users manage own profile" on public.profiles
  for all using (auth.uid() = id) with check (auth.uid() = id);

drop policy if exists "Users manage own wallets" on public.wallets;
create policy "Users manage own wallets" on public.wallets
  for all using (auth.uid() = user_id) with check (auth.uid() = user_id);

drop policy if exists "Users manage own goals" on public.savings_goals;
create policy "Users manage own goals" on public.savings_goals
  for all using (auth.uid() = user_id) with check (auth.uid() = user_id);

drop policy if exists "Users manage own transactions" on public.transactions;
create policy "Users manage own transactions" on public.transactions
  for all using (auth.uid() = user_id) with check (auth.uid() = user_id);

drop policy if exists "Users manage own goal deposits" on public.goal_deposits;
create policy "Users manage own goal deposits" on public.goal_deposits
  for all using (auth.uid() = user_id) with check (auth.uid() = user_id);

drop policy if exists "Users manage own budgets" on public.budgets;
create policy "Users manage own budgets" on public.budgets
  for all using (auth.uid() = user_id) with check (auth.uid() = user_id);

drop policy if exists "Users manage own recurring bills" on public.recurring_bills;
create policy "Users manage own recurring bills" on public.recurring_bills
  for all using (auth.uid() = user_id) with check (auth.uid() = user_id);
