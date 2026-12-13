import getpass
import sys

from django.contrib.auth import get_user_model, password_validation
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction


class Command(BaseCommand):
    help = "Create the first administrator, without a default password."

    def add_arguments(self, parser):
        parser.add_argument(
            "--stdin", action="store_true", help="Read username and password on two separate lines"
        )

    @transaction.atomic
    def handle(self, *args, **options):
        User = get_user_model()
        if User.objects.exists():
            self.stdout.write("管理员已存在，未修改账号。")
            return
        if options["stdin"]:
            name = sys.stdin.readline().strip()
            pw = sys.stdin.readline().rstrip("\r\n")
        else:
            name = input("管理员用户名：").strip()
            pw = getpass.getpass("管理员密码（至少 12 位）：")
            if pw != getpass.getpass("再次输入密码："):
                raise CommandError("两次输入不一致")
        user = User(username=name, is_staff=True, is_superuser=True, is_active=True)
        try:
            password_validation.validate_password(pw, user)
            user.set_password(pw)
            user.full_clean()
        except ValidationError as exc:
            raise CommandError(" / ".join(exc.messages)) from None
        user.save()
        self.stdout.write("管理员已创建。")
