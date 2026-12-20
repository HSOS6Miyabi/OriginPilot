CREATE OR REPLACE FUNCTION op_dashboard_site_update() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
DECLARE owner_name text;
BEGIN
  SELECT username INTO owner_name FROM public.op_site_owners WHERE site_id=NEW.id;
  IF owner_name IS NOT NULL THEN
    PERFORM pg_notify('originpilot_dashboard_update', owner_name);
  END IF;
  RETURN NULL;
END;
$$
-- op:statement
CREATE OR REPLACE TRIGGER op_dashboard_site_update AFTER UPDATE OF config,secret,updated_at ON public.op_sites
FOR EACH ROW WHEN (OLD.config IS DISTINCT FROM NEW.config OR OLD.secret IS DISTINCT FROM NEW.secret OR OLD.updated_at IS DISTINCT FROM NEW.updated_at)
EXECUTE FUNCTION op_dashboard_site_update()
-- op:statement
CREATE OR REPLACE FUNCTION op_dashboard_owner_change() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN
  IF TG_OP <> 'INSERT' THEN
    PERFORM pg_notify('originpilot_dashboard_update', OLD.username);
  END IF;
  IF TG_OP <> 'DELETE' THEN
    PERFORM pg_notify('originpilot_dashboard_update', NEW.username);
  END IF;
  RETURN NULL;
END;
$$
-- op:statement
CREATE OR REPLACE TRIGGER op_dashboard_owner_change AFTER INSERT OR UPDATE OR DELETE ON public.op_site_owners
FOR EACH ROW EXECUTE FUNCTION op_dashboard_owner_change()
-- op:statement
CREATE OR REPLACE FUNCTION op_dashboard_session_change() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN
  -- Expired sessions already close at their exact application deadline.
  IF OLD.expires_at > extract(epoch from statement_timestamp()) THEN
    PERFORM pg_notify('originpilot_dashboard_update', 'auth:' || OLD.username);
  END IF;
  RETURN NULL;
END;
$$
-- op:statement
CREATE OR REPLACE TRIGGER op_dashboard_session_change AFTER DELETE OR UPDATE ON public.op_auth_sessions
FOR EACH ROW EXECUTE FUNCTION op_dashboard_session_change()
-- op:statement
CREATE OR REPLACE FUNCTION op_dashboard_global_change() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
BEGIN
  PERFORM pg_notify('originpilot_dashboard_update', '*');
  RETURN NULL;
END;
$$
-- op:statement
CREATE OR REPLACE TRIGGER op_dashboard_retention_change AFTER UPDATE OF retention_days ON public.op_settings
FOR EACH ROW WHEN (OLD.retention_days IS DISTINCT FROM NEW.retention_days)
EXECUTE FUNCTION op_dashboard_global_change()
-- op:statement
CREATE OR REPLACE TRIGGER op_dashboard_features_change AFTER UPDATE OF disabled ON public.op_feature_settings
FOR EACH ROW WHEN (OLD.disabled IS DISTINCT FROM NEW.disabled)
EXECUTE FUNCTION op_dashboard_global_change()

-- op:statement
CREATE OR REPLACE FUNCTION op_dashboard_events_committed() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog,public AS $$
DECLARE owner_name text;
BEGIN
  FOR owner_name IN
    SELECT DISTINCT o.username
    FROM dashboard_event_rows e JOIN public.op_site_owners o ON o.site_id=e.site_id
  LOOP
    PERFORM pg_notify('originpilot_dashboard_update', owner_name);
  END LOOP;
  RETURN NULL;
END;
$$
-- op:statement
CREATE OR REPLACE TRIGGER op_dashboard_events_committed AFTER INSERT ON public.op_events
REFERENCING NEW TABLE AS dashboard_event_rows FOR EACH STATEMENT
EXECUTE FUNCTION op_dashboard_events_committed()
