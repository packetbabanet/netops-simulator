-- 008: DevOps track (missions4.js, families dv1-dv10)
INSERT OR IGNORE INTO catalog (fam, dom, kind, topic, dif, lv, dif0, lv0) VALUES
  ('dv1', 'dvo', 'incident', 'Docker Compose API down after release: env, memory, port mapping or port conflict', 2, 1, 2, 1),
  ('dv2', 'dvo', 'incident', 'nginx reverse proxy 502 / down: upstream port, stopped container, config syntax', 2, 1, 2, 1),
  ('dv3', 'dvo', 'incident', 'GitLab CI pipeline red: YAML, stage, CI variable or image tag', 3, 2, 3, 2),
  ('dv4', 'dvo', 'incident', 'GitOps rollback with git revert on a protected branch', 4, 3, 4, 3),
  ('dv5', 'dvo', 'incident', 'Docker host disk full: images, container logs, build cache', 2, 1, 2, 1),
  ('dv6', 'dvo', 'incident', 'systemd service down after reboot: disabled, ExecStart path, dependency', 2, 1, 2, 1),
  ('dv7', 'dvo', 'incident', 'Kubernetes app down after release: image tag, crash, Service selector or targetPort', 3, 2, 3, 2),
  ('dv8', 'dvo', 'build', 'Kubernetes rolling update with scaling, change-cause and GitOps manifest', 4, 3, 4, 3),
  ('dv9', 'dvo', 'incident', 'expired TLS certificate on nginx: renew, cert path, reload hook', 3, 2, 3, 2),
  ('dv10', 'dvo', 'incident', 'container DNS: default bridge, daemon DNS, wrong service name', 3, 2, 3, 2);
