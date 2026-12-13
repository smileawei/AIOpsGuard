import django.db.models.deletion
import django.utils.timezone
import panel.models
from django.db import migrations, models


class Migration(migrations.Migration):

    initial = True

    dependencies = [
    ]

    operations = [
        migrations.CreateModel(
            name='Audit',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('created', models.DateTimeField(db_index=True, default=django.utils.timezone.now)),
                ('run', models.CharField(blank=True, db_index=True, max_length=32)),
                ('alias', models.CharField(blank=True, db_index=True, max_length=48)),
                ('action', models.CharField(max_length=40)),
                ('result', models.CharField(default='ok', max_length=20)),
                ('code', models.CharField(blank=True, max_length=40)),
            ],
        ),
        migrations.CreateModel(
            name='Host',
            fields=[
                ('id', models.CharField(default=panel.models.uid, editable=False, max_length=32, primary_key=True, serialize=False)),
                ('created', models.DateTimeField(db_index=True, default=django.utils.timezone.now, editable=False)),
                ('revision', models.CharField(default=panel.models.uid, editable=False, max_length=32)),
                ('alias', models.CharField(max_length=48, unique=True, verbose_name='主机别名')),
                ('address', models.CharField(max_length=253, verbose_name='地址')),
                ('port', models.PositiveIntegerField(default=22, verbose_name='SSH 端口')),
                ('username', models.CharField(max_length=32, verbose_name='SSH 用户名')),
                ('host_key', models.CharField(max_length=4096, verbose_name='可信主机公钥')),
                ('fingerprint', models.CharField(editable=False, max_length=100)),
                ('key_name', models.CharField(max_length=64, verbose_name='执行端 SSH 密钥')),
                ('enabled', models.BooleanField(default=True, verbose_name='启用主机')),
            ],
            options={
                'abstract': False,
            },
        ),
        migrations.CreateModel(
            name='LoginAttempt',
            fields=[
                ('address', models.CharField(max_length=64, primary_key=True, serialize=False)),
                ('count', models.PositiveIntegerField(default=0)),
                ('start', models.DateTimeField(default=django.utils.timezone.now)),
            ],
        ),
        migrations.CreateModel(
            name='Preferences',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('retention', models.PositiveIntegerField(default=30, verbose_name='对话保留天数')),
                ('steps', models.PositiveIntegerField(default=8, verbose_name='每轮采集上限')),
                ('seconds', models.PositiveIntegerField(default=180, verbose_name='每轮最长秒数')),
            ],
        ),
        migrations.CreateModel(
            name='Conversation',
            fields=[
                ('id', models.CharField(default=panel.models.uid, editable=False, max_length=32, primary_key=True, serialize=False)),
                ('created', models.DateTimeField(db_index=True, default=django.utils.timezone.now, editable=False)),
                ('alias', models.CharField(max_length=48)),
                ('host_revision', models.CharField(max_length=32)),
                ('updated', models.DateTimeField(db_index=True, default=django.utils.timezone.now)),
                ('mode', models.CharField(default='diagnose', max_length=12)),
                ('host', models.ForeignKey(null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='sessions', to='panel.host')),
            ],
            options={
                'abstract': False,
            },
        ),
        migrations.CreateModel(
            name='Profile',
            fields=[
                ('id', models.CharField(default=panel.models.uid, editable=False, max_length=32, primary_key=True, serialize=False)),
                ('created', models.DateTimeField(db_index=True, default=django.utils.timezone.now, editable=False)),
                ('role', models.CharField(choices=[('sre', 'SRE 分析'), ('review', '独立审核')], max_length=8, verbose_name='模型职责')),
                ('name', models.CharField(max_length=64, unique=True, verbose_name='配置名称')),
                ('revision', models.CharField(default=panel.models.uid, editable=False, max_length=32)),
                ('endpoint', models.CharField(max_length=512, verbose_name='API 基础地址')),
                ('internal', models.BooleanField(default=False, verbose_name='允许指定的内网或宿主机服务')),
                ('model', models.CharField(max_length=160, verbose_name='请求模型 ID')),
                ('expected', models.CharField(blank=True, max_length=160, verbose_name='预期返回模型 ID')),
                ('token', models.TextField(editable=False)),
                ('active', models.BooleanField(default=True, verbose_name='设为当前使用的模型')),
            ],
            options={
                'constraints': [models.UniqueConstraint(condition=models.Q(('active', True)), fields=('role',), name='one_profile_per_role')],
            },
        ),
        migrations.CreateModel(
            name='Run',
            fields=[
                ('id', models.CharField(default=panel.models.uid, editable=False, max_length=32, primary_key=True, serialize=False)),
                ('created', models.DateTimeField(db_index=True, default=django.utils.timezone.now, editable=False)),
                ('status', models.CharField(choices=[('queued', '排队中'), ('running', '诊断中'), ('done', '已完成'), ('denied', '审核拒绝'), ('failed', '未完成'), ('cancelled', '已取消')], db_index=True, default='queued', max_length=12)),
                ('permit', models.JSONField()),
                ('question', models.TextField()),
                ('code', models.CharField(blank=True, max_length=40)),
                ('finished', models.DateTimeField(null=True)),
                ('conversation', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='runs', to='panel.conversation')),
            ],
        ),
        migrations.CreateModel(
            name='Event',
            fields=[
                ('id', models.CharField(default=panel.models.uid, editable=False, max_length=32, primary_key=True, serialize=False)),
                ('created', models.DateTimeField(db_index=True, default=django.utils.timezone.now, editable=False)),
                ('kind', models.CharField(max_length=20)),
                ('data', models.TextField()),
                ('run', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='events', to='panel.run')),
            ],
            options={
                'ordering': ['created', 'id'],
            },
        ),
        migrations.AddConstraint(
            model_name='run',
            constraint=models.UniqueConstraint(condition=models.Q(('status__in', ('queued', 'running'))), fields=('conversation',), name='one_open_per_conversation'),
        ),
    ]
