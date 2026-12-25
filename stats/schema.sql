CREATE TABLE IF NOT EXISTS reads (
  id TEXT PRIMARY KEY,        -- random, new for every page view
  day TEXT NOT NULL,          -- UTC, like 2026-12-24
  slug TEXT NOT NULL,         -- which post
  seconds INTEGER NOT NULL,   -- time spent reading
  depth INTEGER NOT NULL,     -- how far down the post, in percent
  section TEXT NOT NULL,      -- last heading reached, empty = still in the intro
  asked_ai INTEGER NOT NULL,  -- 1 = clicked one of the "Talk it through with AI" buttons
  linkedin INTEGER NOT NULL,  -- 1 = clicked a LinkedIn link
  source TEXT NOT NULL        -- site they came from, empty = unknown
);
