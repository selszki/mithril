MITHRIL_CSS = """
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
           background: #0f1117; color: #e2e8f0; font-size: 14px; line-height: 1.6; }
    .container { max-width: 1100px; margin: 0 auto; padding: 24px; }
    header { display: flex; justify-content: space-between; align-items: center;
             border-bottom: 1px solid #1e293b; padding-bottom: 16px; margin-bottom: 24px; }
    .logo { font-size: 18px; display: flex; align-items: center; gap: 8px; }
    .logo strong { color: #818cf8; }
    .meta { text-align: right; font-size: 12px; color: #64748b; }
    .tag { background: #1e293b; color: #818cf8; padding: 2px 8px; border-radius: 4px; font-size: 11px; }
    section { background: #1e293b; border-radius: 8px; padding: 20px; margin-bottom: 20px; }
    h2 { color: #818cf8; font-size: 16px; margin-bottom: 16px; border-bottom: 1px solid #334155; padding-bottom: 8px; }
    .score-card { background: #0f172a; border-radius: 8px; padding: 20px; text-align: center; margin-bottom: 16px; }
    .score-number { font-size: 64px; font-weight: 800; line-height: 1; }
    .score-label { font-size: 12px; color: #64748b; text-transform: uppercase; letter-spacing: 1px; margin-top: 4px; }
    .metrics-grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; }
    .metric { background: #0f172a; border-radius: 6px; padding: 12px; text-align: center; }
    .metric-value { font-size: 28px; font-weight: 700; color: #e2e8f0; }
    .metric-label { font-size: 11px; color: #64748b; text-transform: uppercase; letter-spacing: 0.5px; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th { text-align: left; color: #64748b; font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px;
         padding: 8px 12px; border-bottom: 1px solid #334155; }
    td { padding: 10px 12px; border-bottom: 1px solid #1e293b; color: #cbd5e1; }
    tr:last-child td { border-bottom: none; }
    tr:hover td { background: #0f172a; }
    footer { text-align: center; color: #475569; font-size: 12px; padding: 20px;
             border-top: 1px solid #1e293b; margin-top: 24px; }
    footer a { color: #6366f1; text-decoration: none; }
"""
