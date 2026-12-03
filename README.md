# wakewill-comments

Reader comments for **wakewill.blog**. This repo is the moderation hub and data
store — comments live here, not on the blog's hosting.

## Flow

1. A reader submits a comment on the blog (name + comment, no login).
2. The blog's `/api/comments.php` endpoint writes it to **`pending/`** in this repo.
3. The **Inspect comments** GitHub Action (`.github/workflows/inspect.yml`) runs
   `inspect_comment.py`, which checks for unsafe links, spam and HTML/script markup:
   - **Pass** → appended to **`approved/<post-slug>.json`** (what the blog shows).
   - **Fail** → written to **`rejected/<id>.json`** with the reasons.
4. The blog reads `approved/<post-slug>.json` and displays those comments.

Nothing is published until it passes inspection — comments are not instant.

## Folders

- `pending/` — awaiting inspection (transient).
- `approved/` — published comments, one JSON array per post slug.
- `rejected/` — failed inspection, kept with reasons for review.

## Moderation

To remove a published comment, edit the matching `approved/<slug>.json` and delete
the entry. To publish something that was wrongly rejected, move it into the right
`approved/<slug>.json`. The blog updates on its next load.

## Tuning the filter

Edit `inspect_comment.py` — the lists `SHORTENERS`, `BAD_TLDS`, `SPAM_WORDS`, and the
`MAX_LINKS` limit control what gets rejected.
