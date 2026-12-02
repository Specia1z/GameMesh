CREATE TABLE IF NOT EXISTS users (
  id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
  email text NOT NULL UNIQUE,
  display_name text NOT NULL,
  password_hash text NOT NULL,
  role text NOT NULL DEFAULT 'player' CHECK (role IN ('admin','player')),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended')),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS games (
  id text PRIMARY KEY,
  name text NOT NULL,
  subtitle text NOT NULL DEFAULT '',
  category text NOT NULL DEFAULT '其他',
  protocol text NOT NULL DEFAULT 'udp',
  discovery text NOT NULL DEFAULT 'manual',
  default_port integer NOT NULL DEFAULT 0 CHECK (default_port BETWEEN 0 AND 65535),
  max_members integer NOT NULL DEFAULT 8 CHECK (max_members BETWEEN 2 AND 250),
  enabled boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS relay_lines (
  id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
  name text NOT NULL,
  region text NOT NULL,
  endpoint text NOT NULL UNIQUE,
  status text NOT NULL DEFAULT 'maintenance' CHECK (status IN ('active','maintenance','offline')),
  capacity_mbps integer NOT NULL DEFAULT 100,
  health numeric(5,2) NOT NULL DEFAULT 100,
  latency_ms integer NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE SEQUENCE IF NOT EXISTS room_network_seq START WITH 1;
CREATE TABLE IF NOT EXISTS rooms (
  id text PRIMARY KEY DEFAULT gen_random_uuid()::text,
  name text NOT NULL,
  game_id text NOT NULL REFERENCES games(id),
  region text NOT NULL,
  relay_id text REFERENCES relay_lines(id),
  creator_id text NOT NULL REFERENCES users(id),
  virtual_network cidr NOT NULL UNIQUE,
  capacity integer NOT NULL CHECK (capacity BETWEEN 2 AND 250),
  password_hash text,
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','starting','closed')),
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL DEFAULT now() + interval '12 hours'
);
CREATE INDEX IF NOT EXISTS rooms_status_created_idx ON rooms(status, created_at DESC);

CREATE TABLE IF NOT EXISTS room_memberships (
  room_id text NOT NULL REFERENCES rooms(id) ON DELETE CASCADE,
  user_id text NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  ip_host smallint NOT NULL CHECK (ip_host BETWEEN 1 AND 254),
  role text NOT NULL DEFAULT 'member' CHECK (role IN ('host','member')),
  joined_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY(room_id,user_id),
  UNIQUE(room_id,ip_host)
);

INSERT INTO games(id,name,subtitle,category,protocol,discovery,default_port,max_members) VALUES
  ('minecraft-java','Minecraft Java','我的世界 Java 版','沙盒建造','tcp+udp','multicast',25565,12),
  ('minecraft-bedrock','Minecraft Bedrock','我的世界基岩版','沙盒建造','udp','broadcast',19132,12),
  ('terraria','Terraria','泰拉瑞亚','冒险探索','tcp','manual',7777,8),
  ('stardew-valley','Stardew Valley','星露谷物语','农场模拟','udp','broadcast',24642,8)
ON CONFLICT(id) DO NOTHING;

INSERT INTO relay_lines(id,name,region,endpoint,status,capacity_mbps,health,latency_ms) VALUES
  ('local-dev','本机开发中继','本机','127.0.0.1:9900','maintenance',100,100,1)
ON CONFLICT(id) DO NOTHING;
