#!/usr/bin/env python
# -*- coding: utf-8 -*-
# 日志分析器：增量tail解析访问日志 -> 规则匹配 -> 攻击入库 + 统计聚合
# 特性：游标断点续读、批量提交、正则预编译、超长行跳过，资源占用低
import os, re, json, time, socket, struct
try:
    from urllib.parse import unquote
except ImportError:      # Python2
    from urllib import unquote
from collections import Counter
from public_base import F, Conf, DB, PLUGIN_ROOT, WebServer, Lock, S
from rule_engine import RuleEngine

POS_FILE = os.path.join(PLUGIN_ROOT, 'tmp', 'log_pos.json')
_CIDR_CACHE = {}
_REGION_CACHE = {'mtime': None, 'db': None}


def _cidr_parts(cidr):
    """CIDR -> (base_int, mask_int), 带缓存避免热路径反复 split/inet_aton; 非法返回 None"""
    if cidr in _CIDR_CACHE:
        return _CIDR_CACHE[cidr]
    v = None
    try:
        addr, bits = cidr.split('/', 1)
        bits = int(bits)
        if 0 <= bits <= 32:
            base = struct.unpack('!I', socket.inet_aton(addr))[0]
            mask = ((0xffffffff << (32 - bits)) & 0xffffffff) if bits else 0
            v = (base & mask, mask)
    except Exception:
        v = None
    if len(_CIDR_CACHE) > 4096:
        _CIDR_CACHE.clear()
    _CIDR_CACHE[cidr] = v
    return v


def _get_region_db():
    """地区库按文件 mtime 缓存, 避免每行日志都重新读盘/重建网段表"""
    try:
        p = os.path.join(PLUGIN_ROOT, 'rules', 'custom_region.json')
        mt = os.path.getmtime(p) if os.path.exists(p) else 0
    except OSError:
        mt = 0
    if _REGION_CACHE['db'] is None or _REGION_CACHE['mtime'] != mt:
        from region import RegionDB
        _REGION_CACHE['db'] = RegionDB()
        _REGION_CACHE['mtime'] = mt
    return _REGION_CACHE['db']

NGINX_LINE = re.compile(
    r'(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<uri>\S+)[^"]*"\s+'
    r'(?P<status>\d{3})\s+\d+\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)"')
APACHE_LINE = re.compile(
    r'(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^\]]+)\]\s+"(?P<method>[A-Z]+)\s+(?P<uri>\S+)[^"]*"\s+(?P<status>\d{3})')
LOG_TIME_RE = re.compile(r'^(\d{1,2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\s*([+-]\d{4}))?')
_MONTHS = {'jan': 1, 'feb': 2, 'mar': 3, 'apr': 4, 'may': 5, 'jun': 6,
           'jul': 7, 'aug': 8, 'sep': 9, 'oct': 10, 'nov': 11, 'dec': 12}


def parse_log_ts(text, fallback=None):
    """访问日志时间 -> unix 时间戳; 兼容 05/Nov/2026:10:00:01 +0800 与 ISO 格式

    带时区偏移(+0800)时按绝对时间换算, 避免服务器时区与日志时区不一致导致统计偏移。
    """
    now = int(time.time())
    s = str(text or '').strip()
    try:
        m = LOG_TIME_RE.match(s)
        if m:
            d, mon, y, hh, mm, ss, tz = m.groups()
            mon = _MONTHS.get(mon.lower())
            if mon:
                if tz:
                    import calendar
                    off = int(tz[1:3]) * 3600 + int(tz[3:5]) * 60
                    if tz[0] == '-':
                        off = -off
                    ts = int(calendar.timegm((int(y), mon, int(d), int(hh), int(mm), int(ss), 0, 0, 0)) - off)
                else:
                    ts = int(time.mktime((int(y), mon, int(d), int(hh), int(mm), int(ss), 0, 0, -1)))
                # 明显异常(日志时间超前或过旧)时回退, 避免污染统计
                if now - 400 * 86400 < ts < now + 2 * 86400:
                    return ts
        ts = int(float(s))
        if 1000000000 < ts < now + 2 * 86400:
            return ts
    except Exception:
        pass
    return int(fallback or now)


class LogAnalyzer(object):
    def __init__(self):
        self._mu = Lock.get('analyze')

    # ---------- 游标 ----------
    def _load_pos(self):
        return F.read_json(POS_FILE, {}) or {}

    def _save_pos(self, pos):
        F.write_json(POS_FILE, pos)

    # ---------- 匹配 ----------
    def match_request(self, ip, method, uri, ua, referer, site='', ts=None):
        """对单条请求执行全量规则匹配，返回命中的规则列表"""
        rt = RuleEngine().load_runtime()
        hits = []
        if ip in rt['ips'].get('white', set()):
            return hits  # 白名单直接放行
        for wcidr in rt.get('cidr_white') or []:
            if ip_in_cidr(ip, wcidr):
                return hits
        if ip in rt['ips'].get('black', set()):
            hits.append({'rule_type': 'ip_black', 'rule': 'IP黑名单', 'level': 'high',
                         'payload': ip, 'id': 'ip_black', 'mode': 'block', 'pattern': ip})
            return hits
        for cidr in rt.get('cidr', []):
            if ip_in_cidr(ip, cidr):
                hits.append({'rule_type': 'ip_black', 'rule': 'IP段封禁', 'level': 'high',
                             'payload': cidr, 'id': 'cidr', 'mode': 'block', 'pattern': cidr})
        # mode=log 的黑名单: 只记录不拦截
        if ip in rt['ips'].get('black_log', set()):
            hits.append({'rule_type': 'ip_black', 'rule': 'IP黑名单(仅记录)', 'level': 'high',
                         'payload': ip, 'id': 'ip_black', 'mode': 'log', 'pattern': ip})
        for cidr in rt.get('cidr_log') or []:
            if ip_in_cidr(ip, cidr):
                hits.append({'rule_type': 'ip_black', 'rule': 'IP段封禁(仅记录)', 'level': 'high',
                             'payload': cidr, 'id': 'cidr', 'mode': 'log', 'pattern': cidr})
        if rt.get('regions'):
            try:
                country = _get_region_db().lookup(ip)
                if country:
                    for rg in rt.get('regions', []):
                        if rg.get('pattern') == country:
                            hits.append({'rule_type': 'ip_region', 'rule': '地区封禁:%s' % country,
                                         'level': 'medium', 'payload': country, 'id': rg.get('id'),
                                         'mode': rg.get('mode', 'block'), 'pattern': country})
            except Exception:
                pass
        scan = unquote(uri)[:2048]
        targets = [('sqli', scan), ('xss', scan), ('path_scan', scan.lower()),
                   ('trojan', scan.lower()), ('upload', scan),
                   ('url', uri), ('ua', ua), ('referer', referer), ('bot', ua)]
        for rtype, text in targets:
            for r in rt['regex'].get(rtype, []):
                try:
                    if r['re'].search(text):
                        hits.append({'rule_type': rtype, 'rule': r['name'] or r['id'],
                                     'level': r['level'], 'payload': text[:512], 'id': r['id'],
                                     'mode': r.get('mode', 'block'),
                                     'pattern': r.get('pattern') or ''})
                except Exception:
                    continue
        return hits

    # ---------- 批量分析 ----------
    def analyze_all(self, max_lines=200000):
        """增量解析所有访问日志，返回本次统计（供面板与计划任务）

        修正点:
        - 记录真实读取偏移(而非文件大小), 避免单轮达上限后丢日志
        - 单轮按行数真实限流(旧实现 max_lines*4096 等于没有上限)
        - 使用日志行内时间入库, 统计趋势/今日才准确
        - 单轮内去重, 避免游标回退或重叠读取产生重复攻击记录
        - 采集 Nginx + Apache 访问日志(含宝塔分站日志), 站点归属优先取日志文件名
        """
        with self._mu:
            pos = self._load_pos()
            # 保留仍存在文件的旧游标(配额不足未处理的文件下轮继续), 清理已删除文件
            new_pos = {}
            for k, v in pos.items():
                try:
                    if os.path.exists(k):
                        new_pos[k] = v
                except Exception:
                    continue
            stats = {'lines': 0, 'attacks': 0, 'ips': Counter(), 'types': Counter(),
                     'top_uris': Counter(), 'sites': Counter(), 'dedupe': 0}
            batch = []
            hit_cnt = {}      # 规则命中统计 {(rule_type, rule_id): n}, 供效果评估
            seen = set()      # 单轮去重: (site, ip, ts, uri)
            logs, seenp = [], set()
            for web in ('nginx', 'apache'):
                try:
                    for p in (WebServer.access_logs(web) or []):
                        if p not in seenp and os.path.isfile(p):
                            seenp.add(p)
                            logs.append(p)
                except Exception:
                    pass

            def _mt(p):
                try:
                    return os.path.getmtime(p)
                except OSError:
                    return 0
            logs.sort(key=_mt, reverse=True)
            logs = logs[:50]          # 多站点场景允许更多日志文件, 按最新优先
            quota = max_lines
            login_hits = {}
            lg = Conf.get('login_guard', {}) or {}
            lg_paths = [str(x) for x in (lg.get('paths') or []) if str(x).strip()] if lg.get('enable') else []
            for path in logs:
                if quota <= 0:
                    continue
                try:
                    size = os.path.getsize(path)
                except OSError:
                    continue
                key = path
                try:
                    inode = os.stat(path).st_ino
                except OSError:
                    continue
                if key not in pos:
                    # 首次分析: 回溯最近 2MB 历史日志(而非直接跳到文件尾)
                    offset = max(0, size - 2 * 1024 * 1024)
                elif pos[key].get('inode') != inode:
                    offset = 0           # 日志已切割，从头读新文件
                else:
                    offset = min(pos[key].get('i', 0), size)
                if offset >= size:
                    new_pos[key] = {'i': size, 'inode': inode}
                    continue
                site_guess = WebServer.site_for_log(path)
                read = 0
                read_bytes = 0
                buf = ''
                stop = False
                with open(path, 'rb') as fp:
                    fp.seek(offset)
                    while not stop:
                        chunk = fp.read(65536)
                        if not chunk:
                            break
                        read_bytes += len(chunk)
                        buf += chunk.decode('utf-8', 'ignore')
                        if '\n' in buf:
                            head, buf = buf.rsplit('\n', 1)
                            lines = head.split('\n')
                        else:
                            lines = []
                        for line in lines:
                            read += 1
                            stats['lines'] += 1
                            rec = self._parse_line(line, site_guess)
                            if rec:
                                site = rec.get('site') or site_guess or site_of(rec['uri'])
                                rec['site'] = site
                                hits = self.match_request(**rec)
                                if hits:
                                    dkey = (site, rec['ip'], rec['ts'], rec['uri'][:120])
                                    if dkey in seen:
                                        stats['dedupe'] += 1
                                        continue
                                    seen.add(dkey)
                                    stats['attacks'] += 1
                                    stats['ips'][rec['ip']] += 1
                                    stats['sites'][site] += 1
                                    for h in hits:
                                        stats['types'][h['rule_type']] += 1
                                        stats['top_uris'][rec['uri'][:200]] += 1
                                        if h['rule_type'] not in ('ip_black', 'ip_region') and h.get('id'):
                                            hk = (h['rule_type'], h['id'])
                                            hit_cnt[hk] = hit_cnt.get(hk, 0) + 1
                                        batch.append((rec['ts'], rec['ip'], site,
                                                      rec['method'], rec['uri'][:1000], rec['ua'][:300],
                                                      rec['referer'][:300], h['rule'], h['rule_type'],
                                                      h['level'],
                                                      'block' if h.get('mode') == 'block' else 'log',
                                                      h['payload'][:1000]))
                                # 登录/后台暴力破解专项: POST 登录路径计数(后续按阈值临时封禁)
                                if lg_paths and rec.get('method') == 'POST':
                                    upath = rec['uri'].split('?', 1)[0]
                                    if any(upath == p or upath.startswith(p.rstrip('/') + '/') or
                                           upath == p.rstrip('/') for p in lg_paths):
                                        cur = login_hits.get(rec['ip'])
                                        login_hits[rec['ip']] = (cur[0] + 1 if cur else 1)
                            if len(batch) >= 500:
                                self._flush(batch)
                                batch = []
                            if read >= max_lines or read >= quota:
                                stop = True
                                break
                        if stop:
                            break
                quota -= read
                # 真实新偏移 = 起始 + 已读字节 - 未处理尾巴(精确到字节, 避免丢行/重复)
                try:
                    tail = len(buf.encode('utf-8'))
                except Exception:
                    tail = 0
                new_pos[key] = {'i': max(offset, offset + read_bytes - tail), 'inode': inode}
                self._flush(batch)
                batch = []
                if read >= max_lines:
                    break
            self._save_pos(new_pos)
            self._flush(batch)
            if hit_cnt:
                try:
                    RuleEngine().mark_hits_bulk(hit_cnt)
                except Exception:
                    pass
            banned = self._apply_login_guard(login_hits)
            return {'lines': stats['lines'], 'attacks': stats['attacks'],
                    'duplicated': stats['dedupe'],
                    'top_ips': stats['ips'].most_common(20),
                    'types': dict(stats['types']),
                    'top_uris': stats['top_uris'].most_common(30),
                    'sites': dict(stats['sites']),
                    'login_banned': banned}

    def _apply_login_guard(self, login_hits):
        """登录暴破专项: 同一 IP 在单轮(10分钟)内 POST 登录接口达阈值 -> 临时封禁"""
        lg = Conf.get('login_guard', {}) or {}
        if not lg.get('enable') or not login_hits:
            return []
        try:
            thr = max(1, min(int(lg.get('threshold') or 10), 100000))
            ban = max(60, min(int(lg.get('ban') or 3600), 30 * 86400))
        except (TypeError, ValueError):
            thr, ban = 10, 3600
        now = int(time.time())
        re_ = RuleEngine()
        rules = re_.get_rules()
        white = set(r.get('pattern') for r in rules.get('ip_white', []) if r.get('on', True))
        black = set(r.get('pattern') for r in rules.get('ip_black', []))
        banned = []
        for ip, info in login_hits.items():
            cnt = info[0] if isinstance(info, tuple) else info
            if cnt < thr or not S.valid_ip(ip) or ':' in ip or ip in white or ip in black:
                continue
            try:
                re_.add_rule('ip_black', '登录暴破自动封禁:%s' % ip, ip,
                             level='high', mode='block',
                             note='登录接口 POST %d 次/10分钟, 自动封禁 %d 秒' % (cnt, ban),
                             source='login_guard', expire_at=now + ban)
                banned.append(ip)
            except Exception:
                continue
        if banned:
            Conf.audit('login_guard_ban', ', '.join(banned[:20]))
            try:
                from waf_deploy import WafDeploy
                WafDeploy().apply_blacklist()
            except Exception:
                pass
            try:
                from alert_manager import AlertManager
                AlertManager().send('high', '检测到登录暴力破解',
                                    '以下 IP 在登录接口高频 POST，已自动临时封禁 %d 秒：\n%s' %
                                    (ban, ', '.join(banned[:20])), event='attack')
            except Exception:
                pass
        return banned

    def _parse_line(self, line, site=''):
        m = NGINX_LINE.search(line)
        if not m:
            m = APACHE_LINE.search(line)
            if not m:
                return None
            ua, referer = '', ''
        else:
            ua, referer = m.group('ua'), m.group('referer')
        try:
            d = m.groupdict()
            ip = d['ip']
            if not re.match(r'^\d', ip) and ':' not in ip:
                return None
            ts = parse_log_ts(d.get('time'))
            uri = d.get('uri', '/')
            return {'ip': ip, 'method': d.get('method', 'GET'),
                    'uri': uri, 'ua': d.get('ua') or ua,
                    'referer': d.get('referer') or referer,
                    'site': site or site_of(uri), 'ts': ts}
        except Exception:
            return None

    def _flush(self, batch):
        if not batch:
            return
        c = DB.conn()
        c.executemany('INSERT INTO attack_log(ts,ip,site,method,uri,ua,referer,rule,rule_type,level,action,payload)'
                      ' VALUES(?,?,?,?,?,?,?,?,?,?,?,?)', batch)
        c.commit()

    # ---------- 查询 ----------
    @staticmethod
    def _escape_like(s):
        return str(s or '').replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')

    def get_logs(self, page=1, limit=20, rule_type=None, ip=None, level=None,
                 start=None, end=None, keyword=None, site=None, action=None):
        try:
            page = max(1, int(page or 1))
        except (TypeError, ValueError):
            page = 1
        try:
            limit = max(1, min(int(limit or 20), 500))
        except (TypeError, ValueError):
            limit = 20
        where, params = ['1=1'], []
        if rule_type:
            where.append('rule_type=?'); params.append(rule_type)
        if ip:
            where.append('ip=?'); params.append(ip)
        if level:
            where.append('level=?'); params.append(level)
        if site:
            where.append('site=?'); params.append(site)
        if action:
            where.append('action=?'); params.append(action)
        if start:
            try:
                where.append('ts>=?'); params.append(int(float(start)))
            except (TypeError, ValueError):
                pass
        if end:
            try:
                where.append('ts<=?'); params.append(int(float(end)))
            except (TypeError, ValueError):
                pass
        if keyword:
            like = '%%%s%%' % self._escape_like(keyword)
            where.append("(uri LIKE ? ESCAPE '\\' OR payload LIKE ? ESCAPE '\\' OR rule LIKE ? ESCAPE '\\')")
            params += [like] * 3
        cond = ' AND '.join(where)
        total = DB.execute('SELECT COUNT(*) c FROM attack_log WHERE %s' % cond, params, fetch='one')['c']
        rows = DB.execute(
            'SELECT * FROM attack_log WHERE %s ORDER BY id DESC LIMIT ? OFFSET ?' % cond,
            params + [limit, (page - 1) * limit], fetch='all')
        for r in rows:
            r['time_str'] = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(r['ts']))
        return {'total': total, 'rows': rows, 'page': page, 'limit': limit}

    @staticmethod
    def day_start(ts=None):
        """自然日零点(本地时区), 用于"今日拦截"口径"""
        lt = time.localtime(ts or time.time())
        return int(time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1)))

    def get_stats(self, days=7):
        """可视化统计：趋势 / 类型分布 / Top IP / 站点 / 拦截与误报拆分"""
        try:
            days = max(1, min(int(days or 7), 365))
        except (TypeError, ValueError):
            days = 7
        now = int(time.time())
        since = now - days * 86400
        trend = DB.execute(
            "SELECT date(ts,'unixepoch','localtime') d, COUNT(*) c, "
            "SUM(CASE WHEN fp=0 THEN 1 ELSE 0 END) ok FROM attack_log WHERE ts>=? "
            "GROUP BY d ORDER BY d", (since,), fetch='all')
        # 补齐无数据的日期为 0, 避免趋势图把间隔日期直接连线造成误读
        try:
            import datetime
            by_day = dict((x.get('d'), x) for x in trend)
            cur = datetime.date.fromtimestamp(since)
            end = datetime.date.fromtimestamp(now)
            filled = []
            while cur <= end:
                key = cur.strftime('%Y-%m-%d')
                x = by_day.get(key)
                filled.append({'d': key, 'c': int(x.get('c') or 0) if x else 0,
                               'ok': int(x.get('ok') or 0) if x else 0})
                cur += datetime.timedelta(days=1)
            trend = filled
        except Exception:
            pass
        types = DB.execute(
            'SELECT rule_type t, COUNT(*) c FROM attack_log WHERE ts>=? GROUP BY t ORDER BY c DESC',
            (since,), fetch='all')
        topips = DB.execute(
            'SELECT ip, COUNT(*) c FROM attack_log WHERE ts>=? GROUP BY ip ORDER BY c DESC LIMIT 10',
            (since,), fetch='all')
        topsites = DB.execute(
            "SELECT site, COUNT(*) c FROM attack_log WHERE ts>=? AND site!='' "
            'GROUP BY site ORDER BY c DESC LIMIT 10', (since,), fetch='all')
        total = DB.execute('SELECT COUNT(*) c FROM attack_log WHERE ts>=?', (since,), fetch='one')['c']
        period = DB.execute(
            "SELECT SUM(CASE WHEN fp=1 THEN 1 ELSE 0 END) fp, "
            "SUM(CASE WHEN action='block' AND fp=0 THEN 1 ELSE 0 END) blocked "
            'FROM attack_log WHERE ts>=?', (since,), fetch='one') or {}
        day0 = self.day_start()
        agg = DB.execute(
            "SELECT COUNT(*) c, SUM(CASE WHEN fp=1 THEN 1 ELSE 0 END) fp, "
            "SUM(CASE WHEN action='block' AND fp=0 THEN 1 ELSE 0 END) blocked "
            'FROM attack_log WHERE ts>=?', (day0,), fetch='one') or {}
        today = int(agg.get('c') or 0)
        fp_total = int(period.get('fp') or 0)
        return {'days': days, 'total': total, 'today': today,
                'fp': fp_total, 'blocked': int(period.get('blocked') or 0),
                'fp_rate': round(float(fp_total) / total, 4) if total else 0,
                'today_fp': int(agg.get('fp') or 0),
                'today_blocked': int(agg.get('blocked') or 0),
                'day_start': day0,
                'trend': trend, 'types': types, 'top_ips': topips, 'top_sites': topsites}

    def export_logs(self, fmt='json', start=None, end=None, rule_type=None,
                    keyword=None, ip=None, level=None, site=None, action=None):
        fmt = 'csv' if str(fmt or '').lower() == 'csv' else 'json'
        rows = self.get_logs(1, 100000, rule_type=rule_type, ip=ip, level=level,
                             start=start, end=end, keyword=keyword,
                             site=site, action=action)['rows']
        path = os.path.join(PLUGIN_ROOT, 'logs', 'export_%s.%s' % (time.strftime('%Y%m%d%H%M%S'), fmt))
        if fmt == 'csv':
            import csv
            with open(path, 'w') as fp:
                w = csv.writer(fp, lineterminator='\n')
                w.writerow(['time', 'ip', 'site', 'method', 'uri', 'rule', 'type', 'level', 'action', 'payload'])
                for r in rows:
                    w.writerow([r['time_str'], r['ip'], r['site'], r['method'], r['uri'],
                                r['rule'], r['rule_type'], r['level'], r['action'],
                                (r.get('payload') or '')[:200]])
        else:
            F.write_json(path, rows)
        Conf.audit('export_logs', '%s/%d条' % (fmt, len(rows)))
        return path

    def export_stats(self, days=7, fmt='csv'):
        """统计报表导出: CSV(分段落) / JSON; 返回 (path, content, mime, filename)"""
        days = max(1, min(int(days or 7), 365))
        st = self.get_stats(days)
        fp = int(st.get('fp') or 0)
        blocked = int(st.get('blocked') or 0)
        total = int(st.get('total') or 0)
        ts = time.strftime('%Y%m%d%H%M%S')
        fname = 'stats_%dd_%s.%s' % (days, ts, fmt)
        path = os.path.join(PLUGIN_ROOT, 'logs', fname)
        if fmt == 'json':
            content = json.dumps({'days': days, 'generated_at': time.strftime('%Y-%m-%d %H:%M:%S'),
                                  'summary': {'total': total, 'blocked': blocked,
                                              'fp': fp, 'today': st.get('today', 0),
                                              'types': len(st.get('types') or []),
                                              'ips': len(st.get('top_ips') or [])},
                                  'trend': st.get('trend') or [],
                                  'types': st.get('types') or [],
                                  'top_ips': st.get('top_ips') or [],
                                  'top_sites': st.get('top_sites') or []},
                                 ensure_ascii=False, indent=2)
            mime = 'application/json;charset=utf-8'
        else:
            lines = ['# 智御防火墙 统计报表', '# 区间,近 %d 天' % days,
                     '# 生成时间,%s' % time.strftime('%Y-%m-%d %H:%M:%S'), '',
                     '# 汇总', 'metric,value',
                     'total,%d' % total, 'blocked,%d' % blocked, 'false_positive,%d' % fp,
                     'today,%d' % int(st.get('today') or 0), '',
                     '# 每日趋势', 'date,count']
            for x in st.get('trend') or []:
                lines.append('%s,%s' % (x.get('d', ''), x.get('c', 0)))
            lines += ['', '# 类型分布', 'type,count,percent']
            for x in st.get('types') or []:
                c = int(x.get('c') or 0)
                lines.append('%s,%d,%.2f%%' % (x.get('t', ''), c, (c * 100.0 / total) if total else 0))
            lines += ['', '# Top 攻击来源', 'ip,count,percent']
            for x in st.get('top_ips') or []:
                c = int(x.get('c') or 0)
                lines.append('%s,%d,%.2f%%' % (x.get('ip', ''), c, (c * 100.0 / total) if total else 0))
            lines += ['', '# 站点分布', 'site,count,percent']
            for x in st.get('top_sites') or []:
                c = int(x.get('c') or 0)
                lines.append('%s,%d,%.2f%%' % (x.get('site', ''), c, (c * 100.0 / total) if total else 0))
            content = '\ufeff' + '\n'.join(lines) + '\n'
            mime = 'text/csv;charset=utf-8'
        F.write_file(path, content)
        Conf.audit('export_stats', '%sd %s' % (days, fmt))
        return path, content, mime, fname

    def list_sites(self, days=90):
        """攻击日志中出现过的站点列表(供日志页站点筛选)"""
        since = int(time.time()) - max(1, int(days or 90)) * 86400
        try:
            rows = DB.execute("SELECT site, COUNT(*) c FROM attack_log WHERE ts>=? AND site!='' "
                              'GROUP BY site ORDER BY c DESC LIMIT 200', (since,), fetch='all') or []
        except Exception:
            rows = []
        return [{'site': r.get('site'), 'count': int(r.get('c') or 0)} for r in rows]

    def cleanup_old(self):
        """日志保留策略(旧版本 log_keep_days 配置从未生效, 数据库无限增长)"""
        days = int(Conf.get('log_keep_days', 90) or 0)
        removed = 0
        now = int(time.time())
        if days > 0:
            cutoff = now - days * 86400
            row = DB.execute('SELECT COUNT(*) c FROM attack_log WHERE ts<?', (cutoff,), fetch='one')
            removed = int((row or {}).get('c') or 0)
            if removed:
                DB.execute('DELETE FROM attack_log WHERE ts<?', (cutoff,))
        # 学习轨迹/告警历史只保留最近 3000 条, 避免无限膨胀(先计数, 未超限不执行 DELETE)
        try:
            if DB.execute('SELECT COUNT(*) c FROM learn_log', fetch='one')['c'] > 3000:
                DB.execute('DELETE FROM learn_log WHERE id NOT IN '
                           '(SELECT id FROM learn_log ORDER BY id DESC LIMIT 3000)')
            if DB.execute('SELECT COUNT(*) c FROM alerts', fetch='one')['c'] > 3000:
                DB.execute('DELETE FROM alerts WHERE id NOT IN '
                           '(SELECT id FROM alerts ORDER BY id DESC LIMIT 3000)')
        except Exception:
            pass
        # 扫描结果/任务与 FIM 事件同样需要保留期, 否则数据库持续膨胀
        try:
            keep = days if days > 0 else 90
            cutoff2 = now - max(keep, 30) * 86400
            DB.execute('DELETE FROM scan_file WHERE ts<?', (cutoff2,))
            if DB.execute('SELECT COUNT(*) c FROM scan_task', fetch='one')['c'] > 500:
                DB.execute('DELETE FROM scan_task WHERE id NOT IN '
                           '(SELECT id FROM scan_task ORDER BY id DESC LIMIT 500)')
            DB.execute('DELETE FROM fim_event WHERE ts<?', (cutoff2,))
        except Exception:
            pass
        return {'removed': removed, 'keep_days': days}

    def mark_fp(self, log_id, fp=1):
        """误报标记（反馈进入自学习闭环）; 幂等: 重复标记不重复累加, 撤销时回减规则误报计数"""
        row = DB.execute('SELECT * FROM attack_log WHERE id=?', (log_id,), fetch='one')
        if not row:
            raise ValueError('记录不存在')
        old = int(row.get('fp') or 0)
        DB.execute('UPDATE attack_log SET fp=? WHERE id=?', (fp, log_id))
        if fp and not old:
            RuleEngine().mark_hit(row['rule_type'], row['rule'], fp=True)
        elif not fp and old:
            RuleEngine().adjust_fp(row['rule_type'], row['rule'], -1)
        Conf.audit('mark_fp', '%s=%s' % (log_id, fp))
        return True

    def clear_logs(self, before_days=None):
        if before_days:
            DB.execute('DELETE FROM attack_log WHERE ts<?',
                       (int(time.time()) - before_days * 86400,))
        else:
            DB.execute('DELETE FROM attack_log')
        DB.execute("DELETE FROM sqlite_sequence WHERE name='attack_log'")
        return True


# ---------- 工具 ----------
def ip_in_cidr(ip, cidr):
    """IPv4 CIDR 匹配（纯 socket/struct 实现，兼容 Python2.7 与 3.x, 带缓存）"""
    try:
        parts = _cidr_parts(cidr)
        if not parts:
            return False
        addr = struct.unpack('!I', socket.inet_aton(ip))[0]
        return (addr & parts[1]) == parts[0]
    except Exception:
        return False


def site_of(uri):
    """从 URI 推断归属站点标识；文件名/查询串视为站点根路径"""
    if not uri.startswith('/'):
        return uri[:40]
    seg = uri.lstrip('/').split('/')[0]
    if not seg or '?' in seg or '.' in seg:
        return 'default'
    return seg[:40]


def _consumed(*a):
    return 0
