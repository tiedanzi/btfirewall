#!/usr/bin/env python
# -*- coding: utf-8 -*-
# 计划任务入口：日志滚动分析 -> 规则自学习 -> 自动调优/回滚 -> 告警收敛
import sys, os, time, traceback

PLUGIN_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, PLUGIN_DIR)
sys.path.insert(0, os.path.join(PLUGIN_DIR, 'class'))

def _scheduled_scan():
    """每天一次全量扫描 + 每小时一次增量扫描（由同一个10分钟cron按状态判断）"""
    from antivirus import Antivirus
    from public_base import F, PLUGIN_ROOT
    av = Antivirus()
    cfg = av.get_config()
    if not cfg.get('enable', True):
        return {'skip': 'disabled'}
    state_file = os.path.join(PLUGIN_ROOT, 'tmp', 'scan_cron.json')
    st = F.read_json(state_file, {}) or {}
    now = int(time.time())
    today = time.strftime('%Y%m%d')
    full = st.get('last_full') != today
    if not full and now - st.get('last_quick', 0) < 3600:
        return {'skip': 'not_due'}
    r = av.scan(full=full)
    # 只有真正执行过才记录状态: 旧实现即使因互斥/手动扫描而 skip 也会写 last_full,
    # 导致当天的全量查杀被永久跳过
    if r.get('skip'):
        return r
    if full:
        st['last_full'] = today
    st['last_quick'] = now
    F.write_json(state_file, st)
    return r


def _scheduled_fim():
    """文件完整性监控: 开启且到达间隔时比对站点可执行脚本变化"""
    from public_base import Conf, F, PLUGIN_ROOT
    cfg = Conf.get('fim', {}) or {}
    if not cfg.get('enable'):
        return {'skip': 'disabled'}
    state_file = os.path.join(PLUGIN_ROOT, 'tmp', 'fim_state.json')
    st = F.read_json(state_file, {}) or {}
    now = int(time.time())
    interval = max(300, int(cfg.get('interval') or 3600))
    if now - int(st.get('last_run') or 0) < interval:
        return {'skip': 'not_due'}
    from fim import Fim
    return Fim().scan()


def _weekly_report():
    """每周一 9 点后生成 HTML 周报并推送摘要(默认关闭, 可在系统设置开启)"""
    from public_base import Conf, F, PLUGIN_ROOT
    cfg = Conf.get('weekly_report', {}) or {}
    if not cfg.get('enable'):
        return {'skip': 'disabled'}
    lt = time.localtime()
    if lt.tm_wday != 0 or lt.tm_hour < 9:
        return {'skip': 'not_due'}
    state_file = os.path.join(PLUGIN_ROOT, 'tmp', 'weekly_report.json')
    st = F.read_json(state_file, {}) or {}
    today = time.strftime('%Y%m%d')
    if st.get('last_week') == today:
        return {'skip': 'sent'}
    try:
        from report import Report
        from log_analyzer import LogAnalyzer
        path, content, fname = Report().build_html(7)
        s = LogAnalyzer().get_stats(7)
        top = ', '.join('%s(%s)' % (x.get('ip'), x.get('c')) for x in (s.get('top_ips') or [])[:5])
        body = ('近7天共记录攻击 %s 次，拦截生效 %s 次，误报率 %.1f%%。\n主要来源: %s\n'
                '完整报告已保存到服务器: %s' % (
                    s.get('total', 0), s.get('blocked', 0),
                    (s.get('fp_rate') or 0) * 100, top or '暂无', path))
        try:
            from alert_manager import AlertManager
            AlertManager().send('info', '每周防护报告', body, event='digest', force_level=True)
        except Exception:
            pass
        F.write_json(state_file, {'last_week': today, 'path': path, 'time': int(time.time())})
        return {'ok': True, 'path': path, 'file': fname}
    except Exception as e:
        return {'error': str(e)}


def _rotate_cron_log():
    """cron.log 超过 5MB 时轮转, 避免无限增长(当前 shell 仍写旧句柄, 下次执行写新文件)"""
    try:
        from public_base import PLUGIN_ROOT
        p = os.path.join(PLUGIN_ROOT, 'logs', 'cron.log')
        if os.path.exists(p) and os.path.getsize(p) > 5 * 1024 * 1024:
            bak = p + '.1'
            if os.path.exists(bak):
                os.remove(bak)
            os.rename(p, bak)
    except Exception:
        pass


def _expire_rules():
    """清理到期的临时封禁(带 TTL 的 IP 规则), 有变更才重新下发"""
    from rule_engine import RuleEngine
    from waf_deploy import WafDeploy
    try:
        removed = RuleEngine().purge_expired()
        if not removed:
            return {'removed': 0}
        wd = WafDeploy()
        wd.apply_blacklist()
        wd.deploy_all_sites()
        return {'removed': len(removed), 'patterns': [x['pattern'] for x in removed[:20]]}
    except Exception as e:
        return {'error': str(e)}


def run():
    from log_analyzer import LogAnalyzer
    from ai_optimizer import AiOptimizer
    from alert_manager import AlertManager
    from public_base import FLock, F, PLUGIN_ROOT

    _rotate_cron_log()
    try:
        with FLock('cron.lock'):        # 整体互斥: 上一轮(如全量扫描)未结束时本轮直接跳过
            la = LogAnalyzer()
            try:
                with FLock('analyze.lock'):    # 与界面"立即分析"共用锁, 避免并发重复入库
                    stats = la.analyze_all()
                la.cleanup_old()               # 日志保留期清理(log_keep_days)
            except IOError:
                stats = {'skip': 'another analyze running'}
            expired = _expire_rules()         # 到期临时封禁自动解封
            ao = AiOptimizer()
            result = ao.run_cycle()           # 递归自学习：分析 -> 生成/优化规则 -> 评估 -> 回滚
            am = AlertManager()
            am.flush_digest()                 # 告警摘要发送（带频率控制）
            scan = _scheduled_scan()          # 木马定时查杀（全量/增量）
            try:
                fim = _scheduled_fim()        # 文件完整性监控(可选)
            except Exception as e:
                fim = {'error': str(e)}
            try:
                weekly = _weekly_report()     # 每周防护报告(可选)
            except Exception as e:
                weekly = {'error': str(e)}
            try:
                from notify import Notify
                push = Notify().maybe_push()  # 状态/威慑 Webhook 推送（按间隔与阈值）
            except Exception as e:
                push = {'error': str(e)}
            out = {'analyze': stats, 'optimize': result, 'scan': scan,
                   'expired': expired, 'fim': fim, 'weekly': weekly,
                   'push': push, 'time': int(time.time())}
            # 记录最近一次计划任务运行状态(供界面"定时任务"状态查看)
            try:
                F.write_json(os.path.join(PLUGIN_ROOT, 'tmp', 'cron_status.json'), {
                    'last_run': out['time'],
                    'last_run_str': time.strftime('%Y-%m-%d %H:%M:%S'),
                    'analyze_lines': (stats or {}).get('lines', 0),
                    'analyze_attacks': (stats or {}).get('attacks', 0),
                    'analyze_skip': (stats or {}).get('skip', ''),
                    'generated': (result or {}).get('generated', 0),
                    'rollback': (result or {}).get('rollback', False),
                    'scan_threats': (scan or {}).get('threats', '-'),
                    'scan_skip': (scan or {}).get('skip', ''),
                    'expired': (expired or {}).get('removed', 0),
                    'fim_new': (fim or {}).get('new', 0) if isinstance(fim, dict) else 0,
                    'push': str(push)[:300],
                })
            except Exception:
                pass
            return out
    except IOError:
        return {'skip': 'another cron running', 'time': int(time.time())}

if __name__ == '__main__':
    try:
        r = run()
        print('[btfirewall cron] ok: attacks=%s, new_rules=%s, rollback=%s, scan_threats=%s, expired=%s, push=%s' % (
            r.get('analyze', {}).get('attacks', 0),
            r.get('optimize', {}).get('generated', 0),
            r.get('optimize', {}).get('rollback', False),
            r.get('scan', {}).get('threats', '-'),
            r.get('expired', {}).get('removed', 0),
            r.get('push')))
    except Exception:
        print('[btfirewall cron] error:\n%s' % traceback.format_exc())
