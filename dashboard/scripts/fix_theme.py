import os

files = [
    'dashboard/templates/base.html',
    'dashboard/templates/index.html',
    'dashboard/templates/attacks.html',
    'dashboard/templates/blocked_ips.html',
    'dashboard/templates/alerts.html',
    'dashboard/templates/config.html',
    'dashboard/templates/login.html',
    'dashboard/templates/register.html',
]

def replace_in_file(path):
    with open(path, 'r') as f:
        content = f.read()

    # Replacements
    content = content.replace('text-white', 'text-th-text')
    content = content.replace('text-slate-200', 'text-th-text')
    content = content.replace('text-slate-300', 'text-th-text')
    content = content.replace('text-slate-400', 'text-th-muted')
    content = content.replace('text-slate-500', 'text-th-muted')
    content = content.replace('text-slate-600', 'text-th-muted')
    content = content.replace('hover:text-white', 'hover:text-th-text')
    content = content.replace('bg-white/5', 'bg-th-hover')
    content = content.replace('hover:bg-white/5', 'hover:bg-th-hover')
    
    with open(path, 'w') as f:
        f.write(content)

for f_path in files:
    full_path = os.path.join('/Users/wizard/Documents/SynShield', f_path)
    if os.path.exists(full_path):
        replace_in_file(full_path)
