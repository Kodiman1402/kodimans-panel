-- rustpanel schema, migration 0003
-- Optional webhook secret per site.
--
-- The token in the hook URL shows up in proxy logs, browser histories and
-- `Referer` headers; a secret lets the forge prove that the body came from it
-- (`X-Hub-Signature-256`, `X-Gitea-Signature`) or that it knows the shared
-- value (`X-Gitlab-Token`). NULL means the URL token is the only credential,
-- which keeps existing webhook URLs working after the upgrade.
--
-- Stored in clear text for the same reason as `hook_token`: the deploy page has
-- to show it again after a restart, and a new secret replaces the old one fully.

ALTER TABLE sites ADD COLUMN hook_secret TEXT;
