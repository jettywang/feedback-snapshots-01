from django.conf import settings
settings.configure(DATABASES={'default':{'ENGINE':'django.db.backends.sqlite3','NAME':':memory:'}},INSTALLED_APPS=[])
import django; django.setup()
from django.db import connection, transaction
with transaction.atomic():
 with connection.cursor() as c:
  c.execute('select 1'); assert c.fetchone()==(1,)
print("baseline OK")
