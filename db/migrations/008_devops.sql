-- 008: DevOps track (missions4.js, families dv1-dv10)
INSERT OR IGNORE INTO catalog (fam, dom, kind, topic, dif, lv, dif0, lv0) VALUES
  ('dv1', 'dvo', 'incident', 'Docker Compose app container keeps restarting: env, OOM, port or image tag', 2, 1, 2, 1),
  ('dv2', 'dvo', 'incident', 'nginx reverse proxy returns 502 or fails to start', 2, 1, 2, 1),
  ('dv3', 'dvo', 'incident', 'CI/CD pipeline fails: YAML, stage, variable or image', 3, 2, 3, 2),
  ('dv4', 'dvo', 'incident', 'bad commit on protected main: revert and push without rewriting history', 4, 3, 4, 3),
  ('dv5', 'dvo', 'incident', 'Docker host disk full: old images, container logs, build cache', 2, 1, 2, 1),
  ('dv6', 'dvo', 'incident', 'systemd application service down after reboot: disabled, ExecStart or dependency', 2, 1, 2, 1),
  ('dv7', 'dvo', 'incident', 'Kubernetes app down: image tag, crash loop, Service selector or targetPort', 3, 2, 3, 2),
  ('dv8', 'dvo', 'build', 'deploy a new release with Compose: env, memory and health check', 4, 3, 4, 3),
  ('dv9', 'dvo', 'incident', 'TLS certificate expired: renewal, nginx path or reload hook', 3, 2, 3, 2),
  ('dv10', 'dvo', 'incident', 'containers cannot resolve names: daemon DNS, bridge network or alias', 3, 2, 3, 2);
