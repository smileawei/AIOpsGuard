from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('panel', '0001_initial'),
    ]

    operations = [
        migrations.AddField(
            model_name='profile',
            name='completion_limit',
            field=models.BooleanField(default=False, verbose_name='使用 max_completion_tokens 限制输出'),
        ),
    ]
