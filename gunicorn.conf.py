"""Gunicorn settings (loaded automatically). Start with:  gunicorn "app:create_app()" """
import os

bind = f"0.0.0.0:{os.environ.get('PORT', '10000')}"
# One process: the model needs roughly 250 MB and the free instance has 512 MB.
# It also keeps the in-memory rate limits accurate. Threads handle concurrent visitors.
workers = 1
threads = 4
timeout = 180  # loading the model is slow on a small shared CPU
graceful_timeout = 30
keepalive = 5
errorlog = "-"
loglevel = "info"
