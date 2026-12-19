-- Trend points in the time order of their reports. at keeps the report's
-- finish time as the report wrote it, and was compared as text: in one
-- second a time with a fraction sorted before the time without one
-- ("00.5Z" < "00Z"), and an offset other than Z sorted by its local time.
-- at_time is at parsed, filled in for the existing rows when the column is
-- added and for every new row. A time that is not RFC 3339 gives NULL;
-- such points sort after the others, by at as before.

-- trend_point_time parses an RFC 3339 time with Z or a numeric offset, and
-- gives NULL for anything else, a time out of range included. It is
-- immutable for what it accepts: the offset is part of the text, so the
-- session time zone does not change the result, and the ISO form does not
-- depend on DateStyle.
CREATE FUNCTION trend_point_time(t text) RETURNS timestamptz
LANGUAGE plpgsql IMMUTABLE STRICT AS $$
BEGIN
    IF t !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]+)?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$' THEN
        RETURN NULL;
    END IF;
    RETURN t::timestamptz;
EXCEPTION WHEN data_exception THEN
    RETURN NULL;
END
$$;

ALTER TABLE trend_points ADD COLUMN at_time timestamptz GENERATED ALWAYS AS (trend_point_time(at)) STORED;

DROP INDEX trend_points_series;
CREATE INDEX trend_points_series ON trend_points (network_id, kind, node, at_time, at);
