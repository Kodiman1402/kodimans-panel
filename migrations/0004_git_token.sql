-- rustpanel schema, migration 0004
-- Access token for a private Git repository.
--
-- Stored in clear text, like `hook_token` and `hook_secret`: the daemon has to
-- send it on every pull and the panel has no key management of its own. The
-- database file is root-only (0600) and lives outside the docroots, so the
-- token is protected like the other credentials there.
--
-- Unlike the webhook token this one is *write-only*: the deploy page never
-- renders it again, it only reports whether one is stored. There is therefore
-- no reason to make it guessable-free for display — it is a credential issued
-- by the forge, and rotating it means pasting a new one.
--
-- `git_token_user` is the user name that goes with it: GitHub ignores it,
-- GitLab wants `oauth2`, Gitea ignores it. NULL means the daemon's default
-- (`x-access-token`). Both columns stay NULL for public repositories and for
-- sites that deploy by ZIP.

ALTER TABLE sites ADD COLUMN git_token TEXT;
ALTER TABLE sites ADD COLUMN git_token_user TEXT;
