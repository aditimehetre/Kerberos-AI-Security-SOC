import sqlite3

conn = sqlite3.connect('database/kerberos_soc.db')
cursor = conn.cursor()
cursor.execute("SELECT name FROM sqlite_master WHERE type='table'")
print('Tables:', cursor.fetchall())
cursor.execute('PRAGMA table_info(security_events)')
print('security_events schema:', cursor.fetchall())
cursor.execute('PRAGMA table_info(alerts)')
print('alerts schema:', cursor.fetchall())
cursor.execute('SELECT COUNT(*) FROM security_events')
print('Events count:', cursor.fetchone())
cursor.execute('SELECT COUNT(*) FROM alerts')
print('Alerts count:', cursor.fetchone())
cursor.execute('SELECT * FROM security_events LIMIT 3')
rows = cursor.fetchall()
for r in rows:
    print('Event row:', r)
cursor.execute('SELECT * FROM alerts LIMIT 3')
rows = cursor.fetchall()
for r in rows:
    print('Alert row:', r)
conn.close()
