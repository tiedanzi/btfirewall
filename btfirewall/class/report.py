#!/usr/bin/env python
# -*- coding: utf-8 -*-
# 防护报告: 生成可直接查看/下载的 HTML 周报(统计趋势、类型分布、Top IP/站点、木马与规则概况)
import os, time, json
from public_base import F, Conf, DB, PLUGIN_ROOT


def _esc(s):
    return str(s if s is not None else '').replace('&', '&amp;').replace('<', '&lt;') \
        .replace('>', '&gt;').replace('"', '&quot;')


class Report(object):
    def build_html(self, days=7):
        from log_analyzer import LogAnalyzer
        from antivirus import Antivirus
        from rule_engine import RuleEngine
        try:
            days = max(1, min(int(days or 7), 365))
        except (TypeError, ValueError):
            days = 7
        st = LogAnalyzer().get_stats(days)
        try:
            scan = Antivirus().get_stats()
        except Exception:
            scan = {'levels': [], 'quarantined': 0, 'tasks': []}
        try:
            rules = RuleEngine().get_rules()
            rule_total = sum(len(v) for v in rules.values())
            rule_on = sum(1 for v in rules.values() for r in v if r.get('on', True))
        except Exception:
            rule_total, rule_on = 0, 0
        total = int(st.get('total') or 0)
        now = time.strftime('%Y-%m-%d %H:%M:%S')
        html = []
        html.append('<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">')
        html.append('<title>智御防火墙 防护报告（近 %d 天）</title>' % days)
        html.append('<style>body{font:14px/1.7 "Microsoft YaHei",sans-serif;color:#222;'
                    'max-width:920px;margin:28px auto;padding:0 18px}h1{color:#20a53a;font-size:22px}'
                    'h2{font-size:16px;border-left:4px solid #20a53a;padding-left:8px;margin-top:26px}'
                    'table{width:100%;border-collapse:collapse;margin:10px 0}'
                    'th,td{border:1px solid #e3e8ee;padding:7px 9px;text-align:left;font-size:13px}'
                    'th{background:#f5f8fa}.cards{display:flex;gap:12px;flex-wrap:wrap;margin:14px 0}'
                    '.card{flex:1;min-width:140px;border:1px solid #e3e8ee;border-radius:8px;padding:10px 14px}'
                    '.card b{display:block;font-size:22px;color:#20a53a}.muted{color:#888;font-size:12px}'
                    '</style></head><body>')
        html.append('<h1>智御防火墙 防护报告</h1>')
        html.append('<p class="muted">统计区间：近 %d 天 ｜ 生成时间：%s ｜ 防护状态：%s ｜ 模式：%s</p>' % (
            days, now, '运行中' if Conf.get('waf_on', True) else '已关闭', Conf.get('mode', 'standard')))
        html.append('<div class="cards">')
        for label, val in (('总记录', total), ('拦截生效', st.get('blocked', 0)),
                           ('误报率', '%.1f%%' % ((st.get('fp_rate') or 0) * 100)),
                           ('今日拦截', st.get('today_blocked', 0)),
                           ('待处理木马', sum(int(x.get('c') or 0) for x in scan.get('levels', [])
                                          if x.get('level') in ('critical', 'high'))),
                           ('启用规则', '%d/%d' % (rule_on, rule_total))):
            html.append('<div class="card"><span class="muted">%s</span><b>%s</b></div>' % (
                _esc(label), _esc(val)))
        html.append('</div>')

        html.append('<h2>每日攻击趋势</h2><table><tr><th>日期</th><th>攻击次数</th></tr>')
        for x in st.get('trend') or []:
            html.append('<tr><td>%s</td><td>%s</td></tr>' % (_esc(x.get('d')), _esc(x.get('c'))))
        html.append('</table>')

        html.append('<h2>攻击类型分布</h2><table><tr><th>类型</th><th>次数</th><th>占比</th></tr>')
        for x in st.get('types') or []:
            c = int(x.get('c') or 0)
            html.append('<tr><td>%s</td><td>%d</td><td>%.1f%%</td></tr>' % (
                _esc(x.get('t')), c, (c * 100.0 / total) if total else 0))
        html.append('</table>')

        html.append('<h2>Top 攻击来源 IP</h2><table><tr><th>IP</th><th>次数</th><th>占比</th></tr>')
        for x in st.get('top_ips') or []:
            c = int(x.get('c') or 0)
            html.append('<tr><td>%s</td><td>%d</td><td>%.1f%%</td></tr>' % (
                _esc(x.get('ip')), c, (c * 100.0 / total) if total else 0))
        html.append('</table>')

        html.append('<h2>站点分布</h2><table><tr><th>站点</th><th>次数</th><th>占比</th></tr>')
        for x in st.get('top_sites') or []:
            c = int(x.get('c') or 0)
            html.append('<tr><td>%s</td><td>%d</td><td>%.1f%%</td></tr>' % (
                _esc(x.get('site')), c, (c * 100.0 / total) if total else 0))
        if not st.get('top_sites'):
            html.append('<tr><td colspan="3" class="muted">暂无站点维度数据</td></tr>')
        html.append('</table>')

        html.append('<h2>木马查杀概况</h2><table><tr><th>等级</th><th>数量</th></tr>')
        for x in scan.get('levels') or []:
            html.append('<tr><td>%s</td><td>%s</td></tr>' % (_esc(x.get('level')), _esc(x.get('c'))))
        html.append('<tr><td>已隔离</td><td>%s</td></tr></table>' % _esc(scan.get('quarantined', 0)))
        html.append('<p class="muted">本报告由智御防火墙自动生成，数据来源于攻击日志分析与木马扫描结果。</p>')
        html.append('</body></html>')
        content = '\n'.join(html)
        fname = 'report_%s.html' % time.strftime('%Y%m%d%H%M%S')
        path = os.path.join(PLUGIN_ROOT, 'logs', fname)
        F.write_file(path, content)
        Conf.audit('export_report_html', '%sd' % days)
        return path, content, fname
