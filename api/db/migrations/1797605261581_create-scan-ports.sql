-- Up Migration

-- Ports found by a scan, one row per (protocol, port). The primary key lets the
-- worker upsert, so a retried scan never stores duplicates.
CREATE TABLE scan_ports (
  scan_id   uuid    NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
  port      integer NOT NULL CHECK (port BETWEEN 1 AND 65535),
  protocol  text    NOT NULL CHECK (protocol IN ('tcp', 'udp', 'sctp')),
  state     text    NOT NULL, -- open, closed, filtered, ...
  service   text,             -- e.g. http (Nmap's guess)
  product   text,             -- e.g. nginx
  version   text,             -- e.g. 1.27.4
  PRIMARY KEY (scan_id, protocol, port)
);

-- Down Migration

DROP TABLE scan_ports;
