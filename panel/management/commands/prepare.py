from django.core.management import call_command
from django.core.management.base import BaseCommand
from django.db import connection

from panel import jobs
from panel.models import Preferences


class Command(BaseCommand):
    help = "Migrate the control store and atomically publish current policy"

    def handle(self, *args, **options):
        with connection.cursor() as cur:
            cur.execute("PRAGMA journal_mode=WAL")
        call_command("migrate", interactive=False, verbosity=0)
        Preferences.load()
        jobs.publish()
