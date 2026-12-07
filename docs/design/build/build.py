import re, glob, os, sys
SRC='/home/claude/src/src'; DS='/home/claude/ui/messenger-ui'; OUT='/home/claude/out/screens'
css=open(f'{DS}/design-system.css',encoding='utf8').read()
shared_extra=open('/home/claude/shared_extra.css',encoding='utf8').read()
def _rules(c):
    c=re.sub(r'/\*.*?\*/','',c,flags=re.S);out=[];d=0;st=0
    for k,ch in enumerate(c):
        if ch=='{':d+=1
        elif ch=='}':
            d-=1
            if d==0: out.append(c[st:k+1].strip());st=k+1
    return out
_cross=[]
for _p in sorted(glob.glob(f'{SRC}/s*.html')):
    for _st in re.findall(r'<style>(.*?)</style>',open(_p,encoding='utf8').read(),re.S):
        for _r in _rules(_st):
            _sel=_r.split('{')[0]
            if any(k in _sel for k in ('.variant','.sheet-slot','.pkicon','.joinsub')) and _r not in _cross: _cross.append(_r)
shared_cross='\n'.join(_cross)
found=open(f'{DS}/foundations.html',encoding='utf8').read()
sprite=re.search(r'<svg style="display:none" aria-hidden="true">.*?</svg>',found,re.S).group(0)
NEW='''
  <symbol id="i-clip" viewBox="0 0 20 20"><path d="M16.2 9.4 9.9 15.7a3.6 3.6 0 0 1-5.1-5.1l6.6-6.6a2.4 2.4 0 0 1 3.4 3.4L8.4 13.9a1.2 1.2 0 0 1-1.7-1.7l5.9-5.9"/></symbol>
  <symbol id="i-download" viewBox="0 0 20 20"><path d="M10 3.5v9"/><path d="M6.4 9.2 10 12.8l3.6-3.6"/><path d="M3.8 15.8h12.4"/></symbol>
  <symbol id="i-file" viewBox="0 0 20 20"><path d="M5.2 2.8h6.2l3.4 3.4v10.2a.9.9 0 0 1-.9.9H5.2a.9.9 0 0 1-.9-.9V3.7a.9.9 0 0 1 .9-.9Z"/><path d="M11.2 2.9v3.6h3.5"/></symbol>
  <symbol id="i-phone" viewBox="0 0 20 20"><path d="M5.4 3.4h2.3l1.2 3.2-1.5 1a8.4 8.4 0 0 0 4 4l1-1.5 3.2 1.2v2.3a1.5 1.5 0 0 1-1.6 1.5A11.9 11.9 0 0 1 3.9 5a1.5 1.5 0 0 1 1.5-1.6Z"/></symbol>
  <symbol id="i-video" viewBox="0 0 20 20"><rect x="2.4" y="5.2" width="9.8" height="9.6" rx="2"/><path d="m12.2 8.4 5.2-2.6v8.4l-5.2-2.6"/></symbol>
  <symbol id="i-video-off" viewBox="0 0 20 20"><path d="M12.2 12.6a2 2 0 0 1-2 2H4.4a2 2 0 0 1-2-2V7.4a2 2 0 0 1 2-2h4.2"/><path d="m12.2 8.4 5.2-2.6v8.4l-2.4-1.2"/><path d="M3.2 3.4l13.6 13.2"/></symbol>
  <symbol id="i-wifi-off" viewBox="0 0 20 20"><path d="M2.6 8.1a11.3 11.3 0 0 1 4.2-2.3"/><path d="M17.4 8.1a11.3 11.3 0 0 0-5.4-2.9"/><path d="M5.4 11a7 7 0 0 1 2.5-1.5"/><path d="M14.6 11a7 7 0 0 0-3.2-1.6"/><path d="M8.3 13.9a3 3 0 0 1 3.4 0"/><path d="M10 16.4h.01"/><path d="M3.2 3.4l13.6 13.2"/></symbol>
'''
sprite=sprite.replace('</svg>',NEW+'</svg>')
TOKEN='xT9k2Qm7LpV4sB8nYc1Rj6HwEa0DfZu3GiNo5KtXeAq'; assert len(TOKEN)==43
BAD=TOKEN[:20]+'Z'+TOKEN[21:]
log=[]
def rep(h,a,b,name,cnt=None):
    n=h.count(a); assert n>=1,(name,'missing',a[:70])
    if cnt: assert n==cnt,(name,'count',n,a[:50])
    log.append(name); return h.replace(a,b)
def ic(i): return f'<svg class="icon" aria-hidden="true"><use href="#{i}"/></svg>'
def fix(name,h):
    h=re.sub(r'<script.*?</script>','',h,flags=re.S)  # removes Cloudflare beacon + injected script
    if name=='s02-signin':
        h=rep(h,'after 15 minutes of inactivity','after 30 minutes of inactivity','F2 session copy 15->30 min')
        h=rep(h,'Messages stay between you two, on your devices.','Messages are encrypted on your device. Only the two of you can read them.','F3 honest E2EE claim')
    if name=='s06-chat':
        h=rep(h,'Say hello — messages stay on your devices.','Say hello — messages are encrypted on your device.','F3 honest E2EE claim')
    if name=='s10-devices':
        h=rep(h,'Sign in on the new device, then show a pairing code here and approve it. Codes expire after two minutes.','On the new device choose Add this device. Enter the code it shows here, then approve it. Codes expire after two minutes.','F4 pairing direction')
        h=rep(h,'Show pairing code','Enter pairing code','F4 pairing button')
    if name=='s11-add-device':
        h=rep(h,'fill="var(--surface-2)"','style="fill:var(--surface-2)"','F1 svg var() fill')
        h=rep(h,'<p class="s11status">','<p class="s11status" role="status">','F11 status role')
    if name=='s12-accounts':
        i=h.find('avatar--muted" aria-hidden="true">R'); assert 0<i<h.find('Variant · Pending')
        s=h.rfind('<tr>',0,i); e=h.find('</tr>',i)+5; h=h[:s]+h[e:]; log.append('F5 3rd account row removed (two-account rule)')
        h=rep(h,'Your messages stay on your devices.','Your own copy of the chat stays on your devices.','F3 honest E2EE claim')
    if name=='s13-invites':
        for a,b in (('QP72-XM4D','Invite 7F2C'),('K4TR-2L8N','Invite 3B9A'),('9PDW-H6VS','Invite D41E'),('T3MA-C5QK','Invite 8C05')):
            h=rep(h,f'<code>&hellip;{a}</code>',f'<code>{b}</code>','F6 no token fragments in invite list')
    if name=='s14-sessions':
        lis=re.findall(r'<li class="log-row.*?</li>',h,re.S); assert len(lis)==5
        order=[2,0,1,3,4]; new=''.join('      '+lis[k]+'\n' for k in order)
        s=h.find(lis[0]); e=h.find(lis[4])+len(lis[4]); h=h[:s]+new.strip()+h[e:]; log.append('F8 security log order')
        h=rep(h,'<td data-th="Device">MacBook Air</td>','<td data-th="Device">MacBook Air <span class="tag">This one</span></td>','F8 mark current session',1)
    if name=='s15-settings':
        h=rep(h,'class="switch__input" type="checkbox"','class="switch__input" type="checkbox" role="switch"','F12 role=switch')
    if name=='s16-recovery':
        old='<p class="note note--danger">'+ic('i-alert')+'<span>Without a recovery key, history cannot be restored if all devices are lost.</span></p>'
        assert old in h
        h=h.replace(old,'<p class="note">'+ic('i-info')+'<span>Keep your recovery key on paper, away from this device. Without a recovery key, history cannot be restored if all devices are lost.</span></p>',1)
        h=rep(h,'<div class="s16-btns">\n      <button class="btn btn--outline" type="button">','<div class="s16-btns">\n      <button class="btn btn--outline" type="button">','noop') if False else h
        # hint that a new key replaces the old one (Set state only: first s16-btns block)
        i=h.find('</div>',h.find('<div class="s16-btns">'))+6
        h=h[:i]+'\n    <p class="hint">A new key replaces the old one. The old words stop working.</p>'+h[i:]
        # not-set variant gets the warning
        k=h.find('State · Recovery key not set'); j=h.find('</div>',h.find('<div class="s16-btns">',k))+6
        h=h[:j]+'\n      <p class="note note--danger">'+ic('i-alert')+'<span>Without a recovery key, history cannot be restored if all devices are lost.</span></p>'+h[j:]
        log.append('F9 recovery warning shown in the right state')
        h=h.replace('spellcheck="false" autocapitalize="off"','spellcheck="false" autocapitalize="off" autocomplete="off"')
        h=rep(h,'<div class="row"><span class="spinner" aria-hidden="true"></span><span class="fs-13">Checking key…','<div class="row" role="status"><span class="spinner" aria-hidden="true"></span><span class="fs-13">Checking key…','F11 status role')
    if name=='s17-export-delete':
        h=rep(h,'Messages never leave your devices.','Messages are not part of this file, because they are encrypted on your devices.','F3 honest E2EE claim')
        h=rep(h,'Files on your devices','Your copies of shared files','F3 delete scope')
        h=rep(h,'Message history on all devices','Your copy of the history. Meera keeps hers.','F3 delete scope')
    if name=='s18-states':
        h=rep(h,'<p class="banner banner--muted">','<p class="banner banner--muted" role="status">','F11 banner role')
        h=rep(h,'<p class="banner banner--warn">','<p class="banner banner--warn" role="alert">','F11 banner role')
    if name=='s19-calls':
        h=rep(h,'<p class="banner banner--accent">','<p class="banner banner--accent" role="alert">','F11 banner role')
        _b='<span class="callbadge badge badge--accent">'+ic('i-shield')+'Relay connection</span>'
        h=rep(h,_b,'','F16 duplicate relay badge removed',1)
    if name=='s05-setup':
        h=rep(h,'<div class="row"><span class="spinner" aria-hidden="true"></span><span class="fs-13">Creating keys…','<div class="row" role="status"><span class="spinner" aria-hidden="true"></span><span class="fs-13">Creating keys…','F11 status role')
    if name in ('s02-signin','s03-join','s13-invites'):
        h=h.replace('DUET-9F3K-QP71-XM4D',BAD).replace('DUET-9F3K-QP72-XM4D',TOKEN); log.append('F7 43-char demo token')
    return h
def shell(active,theme):
    L=lambda n:f'{n}-{theme}.html'
    items=[('chat','s06-chat','i-chat','Chat'),('devices','s10-devices','i-devices','Devices'),('owner','s12-accounts','i-shield','Owner'),('settings','s15-settings','i-settings','Settings')]
    nav=''.join(f'<a class="nav__link" href="{L(f)}"{" aria-current=\"page\"" if k==active else ""}>{ic(i)}{t}</a>' for k,f,i,t in items)
    side=f'''<div class="shell"><aside class="sidebar" aria-label="Main"><div class="sidebar__brand"><span class="brandmark">{ic('i-lock')}</span><span>Duet</span></div>
<div class="profile"><span class="avatar" aria-hidden="true">A</span><div><div class="profile__name">Aditi</div><div class="profile__role">Owner</div></div></div>
<nav class="nav" aria-label="Sections">{nav}</nav><div class="sidebar__spacer"></div>
<div class="sidebar__footer"><p class="timer">{ic('i-clock')}<span>Session ends in <b class="tnum">23:41</b></span></p><button class="btn btn--outline btn--block" type="button">{ic('i-lock')}Lock now</button></div></aside><div class="main">'''
    tabs=''.join(f'<a class="tabbar__link" href="{L(f)}"{" aria-current=\"page\"" if k==active else ""}>{ic(i)}<span>{t}</span></a>' for k,f,i,t in items)
    return side, f'</div></div><nav class="tabbar" aria-label="Main">{tabs}</nav>'
def build(name,theme):
    h=fix(name,open(f'{SRC}/{name}.html',encoding='utf8').read())
    styles=re.findall(r'<style>(.*?)</style>',h,re.S); h=re.sub(r'<style>.*?</style>','',h,flags=re.S)
    m=re.search(r'%%SHELL:(\w+)%%',h)
    if m:
        side,tabs=shell(m.group(1),theme); h=h.replace(m.group(0),sprite+side); h=re.sub(r'%%TABS:\w+%%',tabs,h)
    h=h.replace('%%SPRITE%%',sprite)
    h=re.sub(r'%%LINK:([\w-]+)%%',lambda x:f'{x.group(1)}-{theme}.html',h)
    h=h.replace('%%IF_DARK:checked%%','checked' if theme=='dark' else '')
    assert '%%' not in h,(name,re.findall(r'%%[^%]+%%',h))
    pin='light' if name=='s09-panic' else theme
    extra='\n.bubble .veil{display:block;margin:-10px -14px;padding:10px 14px;min-height:44px}' + ('' if name!='s09-panic' else '\nhtml{color-scheme:only light}')
    return f'''<!doctype html>
<html lang="en" data-theme="{pin}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="{'only light' if pin=='light' and name=='s09-panic' else 'light dark'}">
<meta name="robots" content="noindex,nofollow,noarchive">
<meta name="referrer" content="no-referrer">
<title>Untitled</title>
<style>
{css}
</style>
<style>
{shared_cross}
{shared_extra}
</style>
<style>
{chr(10).join(styles)}{extra}
</style>
</head>
<body>
{h.strip()}
</body>
</html>
'''
names=[os.path.basename(p)[:-5] for p in sorted(glob.glob(f'{SRC}/s*.html'))]
for n in names:
    for t in ('light','dark'):
        open(f'{OUT}/{n}-{t}.html','w',encoding='utf8').write(build(n,t))
print(len(names)*2,'files built'); print(sorted(set(log)))
