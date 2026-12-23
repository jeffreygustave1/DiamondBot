-- Speed up the per-conversation visitor count used by the owner inbox.
-- Partial index keeps non-visitor rows out of the count index.
CREATE INDEX IF NOT EXISTS bot_widget_messages_visitor_count_idx
  ON bot_widget_messages(conversation_id)
  WHERE role = 'visitor';
