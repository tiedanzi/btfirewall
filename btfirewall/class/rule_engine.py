#!/usr/bin/env python
# -*- coding: utf-8 -*-
# 规则引擎：规则 CRUD / 匹配 / 导入导出 / 备份恢复 / 版本管理
# 规则类型:
#   ip_black / ip_white / ip_region / port_proto / url / ua / referer
#   sqli / xss / upload / trojan / bot / path_scan / freq
import os, re, json, time, copy
from public_base import F, Conf, DB, PLUGIN_ROOT, PLUGIN_DIR, Lock, S

RULE_PATH = os.path.join(PLUGIN_ROOT, 'rules', 'rules.json')
RULE_TYPES = ['ip_black', 'ip_white', 'ip_region', 'port_proto', 'url',
              'ua', 'referer', 'sqli', 'xss', 'upload', 'trojan',
              'bot', 'path_scan', 'freq']

_RUNTIME = None      # 进程内预编译规则缓存（模块级，跨实例共享）


class RuleEngine(object):
    def __init__(self):
        self._mu = Lock.get('rules')

    # ---------- 存储 ----------
    def _load(self):
        rules = None
        corrupt = False
        if os.path.exists(RULE_PATH):
            try:
                with open(RULE_PATH, 'rb') as fp:
                    rules = json.loads(fp.read().decode('utf-8'))
            except Exception:
                rules = None
                corrupt = True
        if corrupt:
            # 规则文件损坏: 保留坏文件副本, 优先从最近版本快照恢复, 避免静默清空全部规则
            try:
                bad = RULE_PATH + '.corrupt.%s' % time.strftime('%Y%m%d%H%M%S')
                with open(RULE_PATH, 'rb') as src, open(bad, 'wb') as dst:
                    dst.write(src.read())
            except Exception:
                pass
            restored = None
            try:
                row = DB.execute('SELECT rules FROM rule_version ORDER BY id DESC LIMIT 1',
                                 fetch='one')
                if row and row.get('rules'):
                    cand = json.loads(row['rules'])
                    if isinstance(cand, dict) and any(isinstance(v, list) for v in cand.values()):
                        restored = cand
            except Exception:
                restored = None
            if restored is None:
                try:
                    restored = F.read_json(os.path.join(PLUGIN_DIR, 'rules', 'default_rules.json'))
                except Exception:
                    restored = None
            rules = restored or {t: [] for t in RULE_TYPES}
            try:
                F.write_json(RULE_PATH, rules)
                Conf.audit('rules_corrupt_recover', '从快照/默认规则恢复')
            except Exception:
                pass
        if not isinstance(rules, dict) or not rules:
            rules = {t: [] for t in RULE_TYPES}
        for t in RULE_TYPES:
            rules.setdefault(t, [])
            if not isinstance(rules.get(t), list):
                rules[t] = []
        return rules

    def _save(self, rules):
        F.write_json(RULE_PATH, rules)
        self.compile_runtime()

    def init_default_rules(self):
        """从内置默认规则库初始化（幂等）"""
        if os.path.exists(RULE_PATH):
            return False
        default = F.read_json(os.path.join(PLUGIN_DIR, 'rules', 'default_rules.json'))
        if not default:
            default = {t: [] for t in RULE_TYPES}
        F.write_json(RULE_PATH, default)
        self.compile_runtime()
        return True

    # ---------- 运行时编译（正则预编译，热路径零开销） ----------
    def compile_runtime(self):
        with self._mu:
            rules = self._load()
            compiled = {'regex': {}, 'ips': {'black': set(), 'white': set(), 'black_log': set()},
                        'cidr': [], 'cidr_log': [], 'cidr_white': [], 'regions': [], 'port': [], 'freq': []}
            for t in ('url', 'ua', 'referer', 'sqli', 'xss', 'upload',
                      'trojan', 'bot', 'path_scan'):
                lst = []
                for r in rules.get(t, []):
                    if not r.get('on', True):
                        continue
                    pat = r.get('pattern', '')
                    if not S.valid_regexp(pat):
                        continue
                    try:
                        lst.append({'id': r['id'], 'name': r.get('name', ''),
                                    'pattern': pat,
                                    're': re.compile(pat, re.I), 'level': r.get('level', 'high'),
                                    'mode': r.get('mode', 'block')})
                    except Exception:
                        continue
                compiled['regex'][t] = lst
            for r in rules.get('ip_black', []):
                if not r.get('on', True):
                    continue        # 界面关掉的名单不应继续参与日志命中(与 Nginx 侧保持一致)
                pat = r.get('pattern', '')
                if not (S.valid_ip(pat) or S.valid_cidr(pat) or ':' in pat):
                    continue
                is_log = r.get('mode') == 'log'      # mode=log: 仅记录, 不参与拦截
                if '/' in pat:
                    if ':' in pat:
                        continue
                    (compiled['cidr_log'] if is_log else compiled['cidr']).append(pat)
                elif ':' in pat:
                    if S.valid_ip(pat):
                        compiled['ips']['black_log' if is_log else 'black'].add(pat)
                else:
                    compiled['ips']['black_log' if is_log else 'black'].add(pat)
            for r in rules.get('ip_white', []):
                if not r.get('on', True):
                    continue
                pat = r.get('pattern', '')
                if not (S.valid_ip(pat) or S.valid_cidr(pat) or ':' in pat):
                    continue
                if '/' in pat:
                    if ':' in pat:
                        continue
                    compiled['cidr_white'].append(pat)
                elif ':' in pat:
                    if S.valid_ip(pat):
                        compiled['ips']['white'].add(pat)
                else:
                    compiled['ips']['white'].add(pat)
            compiled['regions'] = [r for r in rules.get('ip_region', []) if r.get('on', True)]
            compiled['port'] = [r for r in rules.get('port_proto', []) if r.get('on', True)]
            compiled['freq'] = [r for r in rules.get('freq', []) if r.get('on', True)]
            # 编译对象(re.Pattern)与set不可JSON序列化: 内存缓存 + 落盘仅写可序列化摘要
            global _RUNTIME
            _RUNTIME = compiled
            F.write_json(os.path.join(PLUGIN_ROOT, 'tmp', 'runtime_rules.json'), {
                'compiled_at': int(time.time()),
                'regex_counts': dict((k, len(v)) for k, v in compiled['regex'].items()),
                'ip_black_count': len(compiled['ips']['black']),
                'ip_white_count': len(compiled['ips']['white']),
                'cidr_count': len(compiled['cidr'])
            })
            return True

    def load_runtime(self):
        """命中检测热路径: 直接返回内存中的预编译规则"""
        if _RUNTIME is None:
            self.compile_runtime()
        return _RUNTIME

    # ---------- CRUD ----------
    def get_rules(self, rule_type=None):
        rules = self._load()
        if rule_type:
            return rules.get(rule_type, [])
        return rules

    def page_rules(self, rule_type, page=1, limit=20, keyword='', only_on=None):
        """服务端分页(IP 名单量大时避免把全部规则取到前端过滤)"""
        rules = list(self.get_rules(rule_type) or [])
        kw = str(keyword or '').strip().lower()
        if kw:
            rules = [r for r in rules
                     if kw in ('%s %s %s' % (r.get('pattern', ''), r.get('name') or '',
                                             r.get('note') or '')).lower()]
        if only_on is not None:
            rules = [r for r in rules if bool(r.get('on')) == bool(only_on)]
        rules.sort(key=lambda x: -int(x.get('ctime') or 0))
        try:
            page = max(1, int(page or 1))
        except (TypeError, ValueError):
            page = 1
        try:
            limit = max(1, min(int(limit or 20), 200))
        except (TypeError, ValueError):
            limit = 20
        total = len(rules)
        start = (page - 1) * limit
        rows = rules[start:start + limit]
        now = int(time.time())
        for r in rows:
            r.setdefault('expire_at', 0)
            r['expired'] = bool(r.get('expire_at')) and int(r['expire_at']) <= now
        return {'total': total, 'rows': rows, 'page': page, 'limit': limit}

    def purge_expired(self, now=None):
        """清理到期规则(临时封禁), 返回被删除的规则列表"""
        now = int(now or time.time())
        removed = []
        with self._mu:
            rules = self._load()
            for t in RULE_TYPES:
                lst = rules.get(t, [])
                keep = []
                for r in lst:
                    ea = int(r.get('expire_at') or 0)
                    if ea and ea <= now:
                        removed.append({'type': t, 'pattern': r.get('pattern'),
                                        'id': r.get('id')})
                    else:
                        keep.append(r)
                if len(keep) != len(lst):
                    rules[t] = keep
            if removed:
                self._save(rules)
        if removed:
            Conf.audit('purge_expired', ', '.join('%s:%s' % (x['type'], x['pattern'])
                                                 for x in removed[:20]))
        return removed

    @staticmethod
    def _normalize_pattern(rule_type, pattern):
        """校验并规范化规则内容(新增与编辑共用), 非法时抛 ValueError"""
        pattern = str(pattern or '').strip()
        if not pattern:
            raise ValueError('规则内容不能为空')
        if rule_type in ('ip_black', 'ip_white'):
            pats = S.normalize_ip_pattern(pattern)
            if len(pats) > 1:
                raise ValueError('该区间跨多个网段, 请使用"IP快速封禁"批量添加')
            if not pats:
                raise ValueError('非法的 IP / 网段: %s' % pattern[:64])
            return pats[0]
        if rule_type in ('url', 'ua', 'referer', 'sqli', 'xss', 'upload', 'trojan', 'bot',
                         'path_scan', 'freq'):
            if not S.valid_regexp(pattern):
                raise ValueError('非法的正则表达式(长度<=512 且不能有嵌套量词): %s' % pattern[:64])
            return pattern
        if rule_type == 'port_proto':
            if not re.match(r'^\d{1,5}/(TCP|UDP|ALL)$', pattern, re.I):
                raise ValueError('端口规则格式应为 3306/TCP 或 6379/UDP')
            port = int(pattern.split('/')[0])
            if port < 1 or port > 65535:
                raise ValueError('端口需在 1~65535 之间')
            return '%d/%s' % (port, pattern.split('/')[1].upper())
        if rule_type == 'ip_region':
            if not re.match(r'^[A-Za-z]{2}$', pattern):
                raise ValueError('地区规则应为两位国家代码，如 CN / US')
            return pattern.upper()
        if len(pattern) > 512:
            raise ValueError('规则内容过长(<=512): %s' % pattern[:64])
        return pattern

    @staticmethod
    def normalize_rate(rate):
        """频率规则速率: nginx limit_req 语法, 形如 10r/s 或 120r/m"""
        r = re.sub(r'\s+', '', str(rate or '')).lower()
        if not re.match(r'^\d{1,6}r/[sm]$', r):
            raise ValueError('速率格式应为 10r/s 或 120r/m')
        n = int(r.split('r/')[0])
        if n < 1 or n > 100000:
            raise ValueError('速率需在 1 ~ 100000 之间')
        return r

    @staticmethod
    def normalize_burst(burst):
        try:
            n = int(burst or 0)
        except (TypeError, ValueError):
            n = 0
        if n < 0:
            n = 0
        return min(n, 10000)

    def add_rule(self, rule_type, name, pattern, level='high', mode='block', note='', source='manual',
                 expire_at=0, rate='', burst=0):
        assert rule_type in RULE_TYPES, 'unknown rule type'
        pattern = self._normalize_pattern(rule_type, pattern)
        if level not in ('low', 'medium', 'high', 'critical'):
            level = 'high'
        if mode not in ('block', 'log', 'allow'):
            mode = 'block'
        if rule_type in ('ip_black', 'ip_white') and mode not in ('block', 'log'):
            mode = 'block'
        extra = {}
        if rule_type == 'freq':
            extra = {'rate': self.normalize_rate(rate), 'burst': self.normalize_burst(burst)}
        with self._mu:
            rules = self._load()
            for r in rules[rule_type]:
                if r['pattern'] == pattern:
                    raise ValueError('规则已存在')
            rid = 'r_%s_%s' % (rule_type[:4], hashlib_id(pattern)[:8])
            item = {
                'id': rid, 'name': name or pattern[:32], 'pattern': pattern,
                'level': level, 'mode': mode, 'note': note,
                'source': source, 'on': True, 'ctime': int(time.time()),
                'expire_at': int(expire_at or 0),
                'hits': 0, 'fp': 0}
            item.update(extra)
            rules[rule_type].append(item)
            self._save(rules)
        Conf.audit('add_rule', '%s %s%s' % (rule_type, pattern,
                                            ' (临时至 %s)' % time.strftime('%m-%d %H:%M', time.localtime(expire_at))
                                            if expire_at else ''))
        return rid

    def add_rules_bulk(self, rule_type, patterns, level='high', mode='block',
                       note='', source='manual', limit=5000, expire_at=0):
        """批量新增(单次读写落盘), 返回 {'added','duplicated','invalid','total'}"""
        assert rule_type in RULE_TYPES, 'unknown rule type'
        raw = [str(p).strip() for p in (patterns or []) if str(p).strip()]
        total = len(raw)
        norm, invalid = [], 0
        seen_new = set()
        for p in raw:
            if rule_type in ('ip_black', 'ip_white'):
                pats = S.normalize_ip_pattern(p)
                if not pats:
                    invalid += 1
                    continue
                p = pats[0]
            if p in seen_new:
                continue
            seen_new.add(p)
            norm.append(p)
            if len(norm) >= limit:
                break
        added, duplicated = 0, 0
        with self._mu:
            rules = self._load()
            exists = set(r['pattern'] for r in rules[rule_type])
            for p in norm:
                if p in exists:
                    duplicated += 1
                    continue
                exists.add(p)
                rules[rule_type].append({
                    'id': 'r_%s_%s' % (rule_type[:4], hashlib_id(p)[:8]),
                    'name': (note or '批量封禁') + ' ' + _range_label(p), 'pattern': p,
                    'level': level, 'mode': mode, 'note': '', 'source': source,
                    'on': True, 'ctime': int(time.time()), 'expire_at': int(expire_at or 0),
                    'hits': 0, 'fp': 0})
                added += 1
            if added:
                self._save(rules)
        if added:
            Conf.audit('add_rules_bulk', '%s +%d' % (rule_type, added))
        return {'added': added, 'duplicated': duplicated, 'invalid': invalid,
                'total': total}

    def del_rules(self, rule_type, ids=None, all_flag=False, keyword=None):
        """批量删除(单次落盘); all_flag=True 清空该类型; keyword 命中(IP/名称)才删"""
        assert rule_type in RULE_TYPES, 'unknown rule type'
        ids = set(ids or [])
        kw = str(keyword or '').strip().lower()
        removed = 0
        with self._mu:
            rules = self._load()
            before = len(rules[rule_type])
            if all_flag and not kw:
                rules[rule_type] = []
            elif all_flag and kw:
                rules[rule_type] = [r for r in rules[rule_type]
                                    if kw not in ('%s %s' % (r.get('pattern', ''), r.get('name', ''))).lower()]
            elif ids:
                rules[rule_type] = [r for r in rules[rule_type] if r['id'] not in ids]
            else:
                return 0
            removed = before - len(rules[rule_type])
            if removed:
                self._save(rules)
        if removed:
            Conf.audit('del_rules', '%s -%d' % (rule_type, removed))
        return removed

    def del_rule(self, rule_type, rid):
        with self._mu:
            rules = self._load()
            before = len(rules[rule_type])
            rules[rule_type] = [r for r in rules[rule_type] if r['id'] != rid]
            if len(rules[rule_type]) == before:
                raise ValueError('规则不存在')
            self._save(rules)
        Conf.audit('del_rule', '%s %s' % (rule_type, rid))
        return True

    def update_rule(self, rule_type, rid, kv):
        # 编辑规则同样需要校验: 非法内容会写进 Nginx 配置, 导致下发失败并整站回滚
        if rule_type not in RULE_TYPES:
            raise ValueError('未知规则类型')
        if 'pattern' in kv:
            kv['pattern'] = self._normalize_pattern(rule_type, kv['pattern'])
        if 'level' in kv and kv['level'] not in ('low', 'medium', 'high', 'critical'):
            raise ValueError('无效的级别: %s' % kv['level'])
        if 'mode' in kv:
            if kv['mode'] not in ('block', 'log', 'allow'):
                raise ValueError('无效的动作: %s' % kv['mode'])
            if rule_type in ('ip_black', 'ip_white') and kv['mode'] not in ('block', 'log'):
                kv['mode'] = 'block'
        if 'on' in kv:
            kv['on'] = bool(kv['on'])
        if rule_type == 'freq':
            if 'rate' in kv:
                kv['rate'] = self.normalize_rate(kv['rate'])
            if 'burst' in kv:
                kv['burst'] = self.normalize_burst(kv['burst'])
        with self._mu:
            rules = self._load()
            hit = None
            for r in rules[rule_type]:
                if r['id'] == rid:
                    if 'pattern' in kv and kv['pattern'] != r.get('pattern'):
                        for other in rules[rule_type]:
                            if other is not r and other.get('pattern') == kv['pattern']:
                                raise ValueError('规则内容已存在')
                    for k in ('name', 'pattern', 'level', 'mode', 'on', 'note', 'rate', 'burst'):
                        if k in kv and (k in ('rate', 'burst') and rule_type != 'freq'):
                            continue
                        if k in kv:
                            r[k] = kv[k]
                    hit = r
            if not hit:
                raise ValueError('规则不存在')
            self._save(rules)
        Conf.audit('update_rule', '%s %s %s' % (rule_type, rid, str(kv)[:200]))
        return True

    # ---------- 导入导出 / 备份恢复 ----------
    def export_rules(self):
        data = {'meta': {'export_time': int(time.time()),
                         'version': Conf.get('__version__', '1.0')},
                'rules': self._load()}
        return data

    def import_rules(self, data, mode='merge'):
        """mode: merge=合并(跳过重复) / cover=覆盖; 逐条做合法性校验与字段白名单"""
        if not isinstance(data, dict) or 'rules' not in data or not isinstance(data.get('rules'), dict):
            raise ValueError('无效的规则文件')
        with self._mu:
            self._backup_snapshot('import')
            if mode == 'cover':
                new = {t: [] for t in RULE_TYPES}
            else:
                new = self._load()
            used_ids = set(x.get('id') for t in RULE_TYPES for x in new.get(t, []))
            imported, skipped = 0, 0
            for t in RULE_TYPES:
                for r in data['rules'].get(t, []):
                    if not isinstance(r, dict) or 'pattern' not in r:
                        skipped += 1
                        continue
                    try:
                        pat = self._normalize_pattern(t, r.get('pattern'))
                    except ValueError:
                        skipped += 1
                        continue
                    if any(x.get('pattern') == pat for x in new[t]):
                        continue
                    rid = str(r.get('id') or '')
                    if not rid or rid in used_ids:
                        rid = 'r_%s_%s' % (t[:4], hashlib_id(pat + str(len(used_ids)))[:8])
                    used_ids.add(rid)
                    item = {
                        'id': rid, 'name': str(r.get('name') or pat[:32])[:120],
                        'pattern': pat,
                        'level': r.get('level') if r.get('level') in ('low', 'medium', 'high', 'critical') else 'high',
                        'mode': r.get('mode') if r.get('mode') in ('block', 'log', 'allow') else 'block',
                        'note': str(r.get('note') or '')[:200],
                        'source': str(r.get('source') or 'import')[:32],
                        'on': bool(r.get('on', True)),
                        'ctime': int(r.get('ctime') or time.time()),
                        'expire_at': int(r.get('expire_at') or 0),
                        'hits': int(r.get('hits') or 0), 'fp': int(r.get('fp') or 0)
                    }
                    if t in ('ip_black', 'ip_white') and item['mode'] not in ('block', 'log'):
                        item['mode'] = 'block'
                    if t == 'freq':
                        try:
                            item['rate'] = self.normalize_rate(r.get('rate'))
                            item['burst'] = self.normalize_burst(r.get('burst'))
                        except ValueError:
                            skipped += 1
                            continue
                    new[t].append(item)
                    imported += 1
            self._save(new)
        Conf.audit('import_rules', '%s imported=%d skipped=%d' % (mode, imported, skipped))
        return {'imported': imported, 'skipped': skipped}

    def _backup_snapshot(self, tag):
        DB.execute('INSERT INTO rule_version(ts,tag,summary,rules,active) VALUES(?,?,?,?,0)',
                   (int(time.time()), tag, 'auto backup',
                    json.dumps(self._load(), ensure_ascii=False)))
        return self._load()

    def create_backup(self, note=''):
        with self._mu:
            self._backup_snapshot(note or 'manual')
        path = os.path.join(PLUGIN_ROOT, 'backup', 'rules_%s.json' % time.strftime('%Y%m%d%H%M%S'))
        F.write_json(path, self.export_rules())
        return path

    def list_backups(self):
        rows = DB.execute('SELECT id,ts,tag,summary,active FROM rule_version ORDER BY id DESC LIMIT 50', fetch='all')
        files = []
        bd = os.path.join(PLUGIN_ROOT, 'backup')
        for f in sorted(os.listdir(bd), reverse=True) if os.path.exists(bd) else []:
            if f.endswith('.json'):
                files.append({'file': f, 'time': f[6:-5]})
        return {'versions': rows, 'files': files}

    def restore(self, version_id=None, file=None):
        """恢复规则: file=备份文件名; version_id 为空时自动取最近一个 stable 快照(再退化为最近快照)"""
        with self._mu:
            if file:
                name = os.path.basename(str(file))
                data = F.read_json(os.path.join(PLUGIN_ROOT, 'backup', name))
                if not data or not isinstance(data.get('rules'), dict):
                    raise ValueError('备份文件无效')
                self._backup_snapshot('before-restore')
                F.write_json(RULE_PATH, data['rules'])
                self.compile_runtime()
                vid, tag = 0, 'file'
            else:
                row = None
                if version_id is not None:
                    row = DB.execute('SELECT id,tag,rules FROM rule_version WHERE id=?',
                                     (version_id,), fetch='one')
                else:
                    row = DB.execute("SELECT id,tag,rules FROM rule_version WHERE tag='stable' "
                                     'ORDER BY id DESC LIMIT 1', fetch='one')
                    if row is None:
                        row = DB.execute('SELECT id,tag,rules FROM rule_version ORDER BY id DESC LIMIT 1',
                                         fetch='one')
                if not row:
                    raise ValueError('版本不存在' if version_id is not None else '还没有可回滚的规则快照')
                cand = json.loads(row['rules'])
                if not isinstance(cand, dict):
                    raise ValueError('版本内容无效')
                self._backup_snapshot('before-rollback')
                F.write_json(RULE_PATH, cand)
                self.compile_runtime()
                vid, tag = row['id'], row.get('tag') or ''
        Conf.audit('restore_rules', str(version_id if version_id is not None else (file or ('latest:' + str(vid)))))
        return {'ok': True, 'version_id': vid, 'tag': tag}

    def _find_rule(self, rules, rule_type, rid):
        lst = rules.get(rule_type, [])
        for r in lst:
            if r['id'] == rid:
                return r
        if rid:
            for r in lst:
                if r.get('name') == rid:
                    return r
        return None

    def mark_hit(self, rule_type, rid, fp=False):
        """规则命中/误报计数（供效果评估）; rid 支持规则ID或名称(兼容历史日志)"""
        with self._mu:
            rules = self._load()
            target = self._find_rule(rules, rule_type, rid)
            if target is None:
                return False
            target['hits'] = target.get('hits', 0) + 1
            if fp:
                target['fp'] = target.get('fp', 0) + 1
            F.write_json(RULE_PATH, rules)
        return True

    def adjust_fp(self, rule_type, rid, delta):
        """调整规则误报计数(撤销误报时 -1), 不低于 0"""
        if not delta:
            return False
        with self._mu:
            rules = self._load()
            target = self._find_rule(rules, rule_type, rid)
            if target is None:
                return False
            target['fp'] = max(0, int(target.get('fp', 0)) + int(delta))
            F.write_json(RULE_PATH, rules)
        return True

    def mark_hits_bulk(self, counter):
        """批量累加命中计数: {(rule_type, rule_id): n} -> 实际更新的规则条数"""
        if not counter:
            return 0
        changed = 0
        with self._mu:
            rules = self._load()
            for (rtype, rid), cnt in counter.items():
                for r in rules.get(rtype, []):
                    if r['id'] == rid:
                        r['hits'] = r.get('hits', 0) + int(cnt)
                        changed += 1
                        break
            if changed:
                self._save(rules)
        return changed


def hashlib_id(s):
    import hashlib
    return hashlib.md5(s.encode('utf-8', 'ignore')).hexdigest()


def _range_label(pattern):
    """/24 网段规则显示为 x.x.x.0-x.x.x.255, 与界面生成格式保持一致"""
    import re
    m = re.match(r'^(\d{1,3}(?:\.\d{1,3}){3})/24$', str(pattern))
    if not m:
        return str(pattern)
    base = m.group(1)
    return '%s-%s255' % (base, base[:base.rfind('.') + 1])
