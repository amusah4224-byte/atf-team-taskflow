# ATF Team Warmup — TaskFlow

A responsive to-do list web app with user accounts, named task lists, and task editing.

## Features
- User registration and login; passwords are stored as secure hashes.
- Create, rename, and delete multiple named lists per user.
- Add, edit, complete/reopen, and delete tasks inside each list.
- Each user's lists and tasks are isolated from other accounts.
- Basic CSRF protection on POST forms.
- Responsive mobile-friendly interface.
- Health check endpoint at `/health`.
- Automatically migrates the earlier warmup database by creating a default list and attaching existing tasks to it.

## Stack
Python, Flask, SQLite, HTML, CSS, Gunicorn, Render.

## Run locally
1. Install Python 3.10+.
2. Run `pip install -r requirements.txt`.
3. Set a strong `SECRET_KEY` environment variable.
4. Run `python app.py`.
5. Visit `http://127.0.0.1:5000`.

## Deploy on Render
Push the repository to GitHub. In Render, choose New + → Blueprint and connect this repository. Render reads `render.yaml`. For durable SQLite data, configure a paid persistent disk and set `DATABASE_PATH` to a path on that disk, or migrate to PostgreSQL. The free web service does not guarantee persistence of its local filesystem.

## Evaluation test
Create a disposable account. Create at least two named lists, rename one list, add tasks to both, edit a task title, complete one task, leave another open, and delete a test list. Confirm one user's lists are not visible in another user's account. Share test credentials privately with ATF only through the channel they specify. Never publish credentials in this repository.

## Known limitations
This is a warmup demonstration, not a production service. It has no email verification or password reset and has not had an independent security audit.
