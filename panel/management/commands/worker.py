from django.core.management.base import BaseCommand

from panel.worker import loop


class Command(BaseCommand):
    help = "Run the single durable diagnostic queue consumer"

    def handle(self, *args, **options):
        loop()
