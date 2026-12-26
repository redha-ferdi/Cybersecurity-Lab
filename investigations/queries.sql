-- Query 1: alert inventory by severity and rule.
SELECT severity, rule, COUNT(*) AS alerts
FROM alerts GROUP BY severity, rule ORDER BY severity, rule;

-- Query 2: timeline for each alert and its evidence.
SELECT a.alert_id, a.rule, e.timestamp, e.kind, e.actor, e.host, e.destination, e.bytes_out
FROM alerts a JOIN alert_evidence x ON a.alert_id=x.alert_id
JOIN events e ON e.id=x.event_id
ORDER BY a.alert_id,e.timestamp,e.id;

-- Query 3: activity for the fictional actor.
SELECT timestamp, kind, host, source_ip, destination, bytes_out
FROM events WHERE actor='demo.operator' ORDER BY timestamp,id;

-- Query 4: external transfer volume in MiB, whole dataset (not sliding-window detection).
SELECT actor,host,destination,ROUND(SUM(bytes_out)/1048576.0,2) AS mib
FROM events WHERE kind='network_transfer' AND destination_zone='external'
GROUP BY actor,host,destination ORDER BY mib DESC;
