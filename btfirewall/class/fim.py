#!/usr/bin/env python
# -*- coding: utf-8 -*-
# 文件完整性监控(FIM): 定时比对站点目录中可执行脚本的新增/修改/删除, 记录事件并告警
# 与木马查杀互补: 查杀看内容特征, FIM 看文件是否在预期之外出现/变化
import os, re, json, time
from public_base import F, Conf, DB, PLUGIN_ROOT, WebServer, Lock

FIM_INDEX = os.path.join(PLUGIN_ROOT, 'tmp', 'fim_index.json')
FIM_STATE = os.path.join(PLUGIN_ROOT, 'tmp', 'fim_state.json')

SCRIPT_EXT = ('php', 'php3', 'php4', 'php5', 'php7', 'phtml', 'phar', 'inc',
              'asp', 'aspx', 'jsp', 'jspx', 'cgi', 'pl', 'py', 'sh', 'ini', 'htaccess')
EXCLUDE_DIRS = ('node_modules', '.git', '.svn', 'vendor', 'cache', 'logs',
                'runtime', 'temp', 'tmp', 'session')
UPLOAD_RE = re.compile(r'/(upload|uploads|attachment|attachments|images|data|files|ueditor)/', re.I)


class Fim(object):
    def __init__(self):
        self._mu = Lock.get('fim')

    def _targets(self):
        roots = ['/www/wwwroot']
        try:
            for s in WebServer.get_sites():
                p = s.get('path')
                if p and os.path.isdir(p):
                    roots.append(p)
        except Exception:
            pass
        out = []
        for p in roots:
            if p not in out and os.path.isdir(p):
                out.append(p)
        return out

    @staticmethod
    def _ext_ok(fn):
        base = fn.lower()
        if base.startswith('.'):
            base = base.lstrip('.')
        ext = base.rsplit('.', 1)[-1] if '.' in base else base
        return ext in SCRIPT_EXT

    def _walk(self):
        out = {}
        n = 0
        for base in self._targets():
            for root, dirs, files in os.walk(base):
                dirs[:] = [d for d in dirs if d not in EXCLUDE_DIRS and not d.startswith('.btfw')]
                for fn in files:
                    if not self._ext_ok(fn):
                        continue
                    p = os.path.join(root, fn)
                    try:
                        st = os.stat(p)
                        out[p] = [int(st.st_mtime), st.st_size]
                    except OSError:
                        continue
                    n += 1
                    if n >= 80000:
                        return out
        return out

    @staticmethod
    def _site_of(path):
        m = re.match(r'^/www/wwwroot/([^/]+)', path)
        if m:
            return m.group(1)
        parts = path.split('/')
        return parts[2] if len(parts) > 2 else 'other'

    def scan(self):
        """对比当前文件快照与上次快照, 记录新增/修改/删除事件"""
        with self._mu:
            old = F.read_json(FIM_INDEX, {}) or {}
            cur = self._walk()
            now = int(time.time())
            events, new_paths = [], []
            for p, meta in cur.items():
                o = old.get(p)
                if o is None:
                    events.append((now, self._site_of(p), p, 'new', meta[1], meta[0]))
                    new_paths.append(p)
                elif list(o) != list(meta):
                    events.append((now, self._site_of(p), p, 'modified', meta[1], meta[0]))
            for p in old:
                if p not in cur:
                    events.append((now, self._site_of(p), p, 'deleted', 0, 0))
            if events:
                try:
                    c = DB.conn()
                    c.executemany('INSERT INTO fim_event(ts,site,path,event,size,mtime,md5,ack) '
                                  'VALUES(?,?,?,?,?,?,?,0)',
                                  [(e[0], e[1], e[2], e[3], e[4], e[5], '') for e in events[:1000]])
                    c.commit()
                    DB.execute('DELETE FROM fim_event WHERE id NOT IN '
                               '(SELECT id FROM fim_event ORDER BY id DESC LIMIT 2000)')
                except Exception:
                    pass
            F.write_json(FIM_INDEX, cur)
            st = {'last_run': now, 'files': len(cur), 'new': len(new_paths),
                  'modified': sum(1 for e in events if e[3] == 'modified'),
                  'deleted': sum(1 for e in events if e[3] == 'deleted')}
            F.write_json(FIM_STATE, st)
            # 上传/数据目录新增可执行脚本: 高置信可疑, 触发告警
            sus = [p for p in new_paths if UPLOAD_RE.search(p)]
            if sus:
                try:
                    from alert_manager import AlertManager
                    AlertManager().send('high', '检测到可疑新增脚本文件',
                                        '文件完整性监控发现上传/数据目录新增可执行文件 %d 个:\n%s' %
                                        (len(sus), '\n'.join(sus[:10])), event='malware')
                except Exception:
                    pass
            return {'files': len(cur), 'new': len(new_paths),
                    'modified': st['modified'], 'deleted': st['deleted'],
                    'suspicious': sus[:20]}

    def state(self):
        st = F.read_json(FIM_STATE, {}) or {}
        st['enable'] = bool((Conf.get('fim', {}) or {}).get('enable'))
        st['interval'] = int((Conf.get('fim', {}) or {}).get('interval') or 3600)
        return st

    def get_events(self, page=1, limit=50, keyword='', event=''):
        try:
            page = max(1, int(page or 1))
            limit = max(1, min(int(limit or 50), 200))
        except (TypeError, ValueError):
            page, limit = 1, 50
        where, params = ['1=1'], []
        if keyword:
            like = '%%%s%%' % str(keyword).replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')
            where.append("(path LIKE ? ESCAPE '\\' OR site LIKE ? ESCAPE '\\')")
            params += [like, like]
        if event in ('new', 'modified', 'deleted'):
            where.append('event=?'); params.append(event)
        cond = ' AND '.join(where)
        total = DB.execute('SELECT COUNT(*) c FROM fim_event WHERE %s' % cond, params, fetch='one')['c']
        rows = DB.execute('SELECT * FROM fim_event WHERE %s ORDER BY id DESC LIMIT ? OFFSET ?' % cond,
                          params + [limit, (page - 1) * limit], fetch='all')
        for r in rows:
            r['time_str'] = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(r['ts']))
        return {'total': total, 'rows': rows, 'page': page, 'limit': limit, 'state': self.state()}

    def clear_events(self):
        DB.execute('DELETE FROM fim_event')
        return True

    def reset_index(self):
        """重置基线: 下次扫描以当前文件为基准, 不产生历史差异事件"""
        F.write_json(FIM_INDEX, self._walk())
        return True
