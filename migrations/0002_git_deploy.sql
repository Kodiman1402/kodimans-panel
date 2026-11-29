-- rustpanel schema, migration 0002
-- Git deploys: the repository a site pulls from, plus the token that lets a
-- forge (GitHub, GitLab, ...) trigger a deploy over HTTP.
--
-- The token is stored in clear text on purpose: the panel has to show the full
-- webhook URL again after a restart. It is compared in constant time, is only
-- valid for one site and can be rotated at any time.
--
-- `git_branch` is stored resolved (default `main`), so the deploy does not have
-- to guess. Both columns stay NULL for sites without a Git source; rows are
-- never rewritten by a later `save_site`, which deliberately omits them.

ALTER TABLE sites ADD COLUMN git_url TEXT;
ALTER TABLE sites ADD COLUMN git_branch TEXT;
ALTER TABLE sites ADD COLUMN hook_token TEXT;

CREATE UNIQUE INDEX idx_sites_hook_token ON sites (hook_token) WHERE hook_token IS NOT NULL;
