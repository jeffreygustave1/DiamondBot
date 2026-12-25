-- Dedicated MAIL_DB only. Do not apply to the shared identity DB.
CREATE TABLE IF NOT EXISTS internal_mail_storage (
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 used_bytes INTEGER NOT NULL DEFAULT 0, message_count INTEGER NOT NULL DEFAULT 0, mailbox_count INTEGER NOT NULL DEFAULT 0,
 CONSTRAINT global_mail_storage_quota CHECK(used_bytes BETWEEN 0 AND 209715200 AND message_count BETWEEN 0 AND 20000 AND mailbox_count BETWEEN 0 AND 10000)
);
INSERT OR IGNORE INTO internal_mail_storage(singleton) VALUES(1);
CREATE TABLE IF NOT EXISTS internal_mailboxes (
 id TEXT PRIMARY KEY, owner_id TEXT NOT NULL UNIQUE,
 used_bytes INTEGER NOT NULL DEFAULT 0, message_count INTEGER NOT NULL DEFAULT 0,
 created_ms INTEGER NOT NULL,
 UNIQUE(id,owner_id),
 CONSTRAINT mailbox_quota CHECK(used_bytes BETWEEN 0 AND 5242880 AND message_count BETWEEN 0 AND 500)
);
CREATE TRIGGER IF NOT EXISTS internal_mailbox_insert_count AFTER INSERT ON internal_mailboxes
BEGIN UPDATE internal_mail_storage SET mailbox_count=mailbox_count+1 WHERE singleton=1; END;
CREATE TABLE IF NOT EXISTS internal_mail_messages (
 id TEXT PRIMARY KEY, mailbox_id TEXT NOT NULL, owner_id TEXT NOT NULL,
 direction TEXT NOT NULL CHECK(direction IN ('inbound','outbound')),
 status TEXT NOT NULL CHECK(status IN ('received','draft','sent')),
 folder TEXT NOT NULL CHECK(folder IN ('inbox','sent','drafts','archive','junk','trash')),
 prior_folder TEXT CHECK(prior_folder IN ('inbox','sent','drafts','archive','junk')),
 summary_iv TEXT NOT NULL, summary_cipher TEXT NOT NULL,
 body_iv TEXT NOT NULL, body_cipher TEXT NOT NULL,
 body_size INTEGER NOT NULL CHECK(body_size BETWEEN 0 AND 16384),
 storage_bytes INTEGER NOT NULL CHECK(storage_bytes BETWEEN 1 AND 30000),
 is_read INTEGER NOT NULL DEFAULT 0 CHECK(is_read IN (0,1)),
 is_starred INTEGER NOT NULL DEFAULT 0 CHECK(is_starred IN (0,1)),
 revision INTEGER NOT NULL DEFAULT 0, created_ms INTEGER NOT NULL,
 updated_ms INTEGER NOT NULL, sent_ms INTEGER,
 delivery_nonce TEXT, client_request_id TEXT,
 FOREIGN KEY(mailbox_id,owner_id) REFERENCES internal_mailboxes(id,owner_id) ON DELETE CASCADE,
 UNIQUE(owner_id,client_request_id)
);
CREATE INDEX IF NOT EXISTS internal_mail_folder ON internal_mail_messages(owner_id,mailbox_id,folder,created_ms DESC,id);
CREATE INDEX IF NOT EXISTS internal_mail_star ON internal_mail_messages(owner_id,mailbox_id,is_starred,created_ms DESC,id);
CREATE UNIQUE INDEX IF NOT EXISTS internal_mail_delivery_owner ON internal_mail_messages(delivery_nonce,owner_id,direction) WHERE delivery_nonce IS NOT NULL;
CREATE TRIGGER IF NOT EXISTS internal_mail_owner_immutable BEFORE UPDATE ON internal_mail_messages
WHEN NEW.owner_id<>OLD.owner_id OR NEW.mailbox_id<>OLD.mailbox_id OR NEW.direction<>OLD.direction OR NEW.id<>OLD.id
BEGIN SELECT RAISE(ABORT,'mail owner immutable'); END;
CREATE TRIGGER IF NOT EXISTS internal_mail_insert_count AFTER INSERT ON internal_mail_messages
BEGIN UPDATE internal_mailboxes SET used_bytes=used_bytes+NEW.storage_bytes,message_count=message_count+1 WHERE id=NEW.mailbox_id AND owner_id=NEW.owner_id; UPDATE internal_mail_storage SET used_bytes=used_bytes+NEW.storage_bytes,message_count=message_count+1 WHERE singleton=1; END;
CREATE TRIGGER IF NOT EXISTS internal_mail_update_count AFTER UPDATE OF storage_bytes ON internal_mail_messages
BEGIN UPDATE internal_mailboxes SET used_bytes=used_bytes+NEW.storage_bytes-OLD.storage_bytes WHERE id=NEW.mailbox_id AND owner_id=NEW.owner_id; UPDATE internal_mail_storage SET used_bytes=used_bytes+NEW.storage_bytes-OLD.storage_bytes WHERE singleton=1; END;
CREATE TRIGGER IF NOT EXISTS internal_mail_delete_count AFTER DELETE ON internal_mail_messages
BEGIN UPDATE internal_mailboxes SET used_bytes=used_bytes-OLD.storage_bytes,message_count=message_count-1 WHERE id=OLD.mailbox_id AND owner_id=OLD.owner_id; UPDATE internal_mail_storage SET used_bytes=used_bytes-OLD.storage_bytes,message_count=message_count-1 WHERE singleton=1; END;
-- Daily durable ceilings. Scope keys are opaque HMACs, not user identifiers.
CREATE TABLE IF NOT EXISTS internal_mail_budget (
 scope TEXT NOT NULL, day TEXT NOT NULL, count INTEGER NOT NULL, ceiling INTEGER NOT NULL,
 PRIMARY KEY(scope,day), CONSTRAINT mail_daily_budget CHECK(count BETWEEN 0 AND ceiling AND ceiling BETWEEN 1 AND 3000)
);
CREATE INDEX IF NOT EXISTS internal_mail_budget_day ON internal_mail_budget(day);

