-- Each audit event carries a signature by the control plane's key, which the
-- database never holds. Events written before this migration have none: they
-- stay, marked as not individually signed. NOT VALID leaves them unchecked
-- and refuses every later insert without a signature (an older control plane
-- still running against this database, say).
ALTER TABLE audit_events ADD COLUMN signature TEXT;
ALTER TABLE audit_events
    ADD CONSTRAINT audit_events_signed CHECK (signature IS NOT NULL) NOT VALID;
