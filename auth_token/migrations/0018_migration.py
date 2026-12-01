from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('auth_token', '0017_migration'),
    ]

    operations = [
        migrations.AddField(
            model_name='mobiledevice',
            name='app_version',
            field=models.CharField(blank=True, max_length=20, null=True, verbose_name='application version'),
        ),
    ]
