PRAGMA foreign_keys = ON;
CREATE TABLE users (
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL DEFAULT '',
  salt BLOB NOT NULL,
  password_hash BLOB NOT NULL,
  iterations INTEGER NOT NULL,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE resources (
  id INTEGER PRIMARY KEY,
  owner_id INTEGER NOT NULL REFERENCES users(id),
  parent_id INTEGER REFERENCES resources(id),
  name TEXT NOT NULL,
  kind TEXT NOT NULL CHECK(kind IN ('FILE','DIR')),
  visibility TEXT NOT NULL DEFAULT 'PRIVATE'
    CHECK(visibility IN ('PRIVATE','SHARED','PUBLIC')),
  public_permissions INTEGER NOT NULL DEFAULT 0 CHECK(public_permissions BETWEEN 0 AND 7),
  size INTEGER NOT NULL DEFAULT 0 CHECK(size >= 0),
  storage_key TEXT UNIQUE,
  sha256 TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE(parent_id, name)
);
CREATE UNIQUE INDEX one_root_per_user ON resources(owner_id) WHERE parent_id IS NULL;
CREATE TABLE acl (
  resource_id INTEGER NOT NULL REFERENCES resources(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  permissions INTEGER NOT NULL CHECK(permissions BETWEEN 1 AND 7),
  PRIMARY KEY(resource_id, user_id)
);
CREATE TABLE audit_logs (
  id INTEGER PRIMARY KEY,
  user_id INTEGER REFERENCES users(id),
  action TEXT NOT NULL,
  resource_id INTEGER,
  result TEXT NOT NULL,
  detail TEXT,
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX resource_parent ON resources(parent_id);
CREATE INDEX resource_owner ON resources(owner_id);
CREATE INDEX acl_user ON acl(user_id);
