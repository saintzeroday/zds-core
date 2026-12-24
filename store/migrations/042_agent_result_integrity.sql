-- Preserve terminal task evidence even when an older poller attempts a stale
-- claim or an older result writer attempts to replace the first outcome.
CREATE TRIGGER IF NOT EXISTS agent_task_terminal_immutable
BEFORE UPDATE ON agent_tasks
WHEN OLD.status IN ('completed','failed') AND (
    NEW.status IS NOT OLD.status OR NEW.result IS NOT OLD.result OR
    NEW.exit_code IS NOT OLD.exit_code OR NEW.error IS NOT OLD.error OR
    NEW.agent_id IS NOT OLD.agent_id OR NEW.task_id IS NOT OLD.task_id OR
    NEW.command IS NOT OLD.command OR NEW.params IS NOT OLD.params OR
    NEW.completed_at IS NOT OLD.completed_at
)
BEGIN
    SELECT RAISE(ABORT, 'terminal agent task evidence is immutable');
END;

-- Optional client-generated submission identities make an acknowledged retry
-- idempotent. Existing legacy clients without an identity remain accepted.
CREATE TABLE IF NOT EXISTS agent_submission_receipts (
    agent_id TEXT NOT NULL,
    submission_id TEXT NOT NULL,
    tenant_id INTEGER NOT NULL,
    payload_sha256 TEXT NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY(agent_id,submission_id)
);
