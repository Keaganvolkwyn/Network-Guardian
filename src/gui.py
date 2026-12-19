"""Network Guardian 2.4 — wxPython live SOC workbench (Windows)."""
import csv
import json
import ipaddress
import os
import threading
import sys
import subprocess
import tempfile
from pathlib import Path
from xml.sax.saxutils import escape

import wx
import wx.lib.buttons as wxbuttons

from workbench_core import ROOT, get_adapters, write_json, digest, utc_now
from guardian_intel import collect, find_nmap, adapter_info, validate_scope
from reporting import safe_csv_value

BG='#f3f5f7'; PANEL='#ffffff'; BORDER='#d9e1e7'; TEXT='#203343'; MUTED='#617485'; ACCENT='#087f8b'
NAV='#112737'; NAV_TEXT='#d9e5ec'; NAV_MUTED='#92a8b8'; NAV_ACTIVE='#23485c'
STRIPE='#f6f9fb'
COLORS={'Critical':'#8e2861','High':'#ae352e','Medium':'#946000','Low':'#236d9c','Informational':'#536779','Unrated':'#705a86'}
STATUS=['Pending Review','Investigating','Escalated','Closed - authorised','Closed - false positive','Closed - confirmed incident']
ASSET_FIELDS=['Manufacturer / model','Device type','Operating system','Department','Business criticality','EDR status','Vulnerability status','Evidence / notes']


# Walkthrough content follows the existing v2.3 user guide.
GUIDE_STEPS = (('Start safely',
  'Collection',
  'Set up the authorised collection scope.',
  '1. Open Collection using the button below.\n'
  '2. Click Refresh adapters if needed. Select an adapter marked Up that connects to a network you own '
  'or have explicit permission to monitor.\n'
  '3. Untick Compare verified baseline if you have not prepared one.\n'
  '4. Keep private network identifiers and evidence local. Do not publish raw screenshots or logs.\n'
  '\n'
  'Check: The correct authorised adapter is selected. No traffic is sent by this guide.'),
 ('Collect passive observations',
  'Collection',
  'Build your first live inventory.',
  '1. Click Collect & review on the Collection page.\n'
  '2. When the collection finishes, open Overview and Assets.\n'
  '3. Check the timestamp, adapter, observed asset count and neighbour states.\n'
  '\n'
  'Check: A new evidence snapshot exists. A dash means not evaluated; zero means the operation was '
  'evaluated and returned no results.\n'
  '\n'
  'Passive collection reads the Windows neighbour cache, which can miss devices or include stale '
  'entries. A cached address is not proof of a currently connected device.'),
 ('Review and enrich assets',
  'Assets',
  'Learn to distinguish observations from analyst-supplied context.',
  '1. Open Assets. Search or sort the inventory, then select a device.\n'
  '2. Review its address, MAC vendor, neighbour state and source.\n'
  '3. Click Edit analyst asset context. Record only verified device details, ownership context, '
  'criticality and notes.\n'
  '4. Save, then select the device again to review your notes.\n'
  '\n'
  'Check: Your analyst context is visible for this snapshot. MAC vendor prefixes do not prove '
  'manufacturer or identity. Notes are stored against the selected evidence snapshot.'),
 ('Create a verified baseline',
  'Baseline',
  'Establish an approved asset inventory.',
  '1. Open Baseline and click Open private baseline CSV.\n'
  '2. Independently verify devices with trusted router records or device settings.\n'
  '3. Add only approved devices to the CSV. Keep its header exactly: ip,mac,hostname,owner. Use actual '
  'IP and colon-separated MAC values; leave optional labels blank when unknown.\n'
  '4. Save the file as UTF-8 CSV. Return to Collection, enable Compare verified baseline and click '
  'Collect & review.\n'
  '5. Open Baseline to review the inventory associated with the new snapshot.\n'
  '\n'
  'Check: A comparison was evaluated. Never automatically approve all discovered devices; a MAC match '
  'is provisional.'),
 ('Run an active assessment',
  'Collection',
  'Collect additional live evidence with explicit permission.',
  '1. Select your authorised adapter and click Use adapter scope. Review the suggested CIDR and narrow '
  'it to the permitted scope if needed.\n'
  '2. Click NVD feed… and select a local CVE JSON 2.0 file if CVE candidate matching is wanted. The '
  'feed is optional for basic exposure checks.\n'
  '3. Enable TCP services + assessment. Enable comparison only if you have a verified baseline.\n'
  '4. Click Active discovery. Confirm only if every target is authorised.\n'
  '5. When complete, check Overview for scope, responsive IPs and the assessment status.\n'
  '\n'
  'Check: Review the scan note; an empty Services page may mean assessment was skipped. The tool limits '
  'assessment to 25 selected TCP ports on up to 32 responsive hosts. It is not a comprehensive '
  'vulnerability scanner.'),
 ('Review services',
  'Services',
  'Understand service fingerprint evidence.',
  '1. Open Services after an active assessment with TCP services enabled.\n'
  '2. Review port, protocol, service, product, version, method, confidence and CPE evidence.\n'
  '3. Compare the observations with trusted device or software records where available.\n'
  '\n'
  'Check: You can explain whether a service name was inferred or based on a probe. An open port does '
  'not establish compromise or unauthorised access. If there are no records, check the collection '
  'status rather than guessing.'),
 ('Assess potential exposures',
  'Assessment',
  'Prioritise findings without overstating the evidence.',
  '1. Open Assessment and select a finding, if present.\n'
  '2. Review its supporting evidence, priority and recommended review action.\n'
  '3. Independently verify software, version, patch state, configuration and relevant vendor advisory '
  'before escalating.\n'
  '\n'
  'Check: You can distinguish an exposure from a CVE candidate. The modified NVD feed is not a complete '
  'database, and exact-version matches do not establish exploitability. No findings does not establish '
  'security. If no finding exists, mark this step complete only after reviewing the assessment status.'),
 ('Triage and document alerts',
  'Investigations',
  'Work through a real SOC investigation.',
  '1. Open Investigations after running a baseline comparison.\n'
  '2. Select an actual alert, if present. Set status to Investigating and enter an analyst name and '
  'notes about the evidence.\n'
  '3. Click Save case update. Verify identity and authorisation against independent records.\n'
  '4. Update the case with findings and an appropriate status: Escalated, Closed - authorised, Closed - '
  'false positive, or Closed - confirmed incident only with supporting evidence.\n'
  '\n'
  'Check: Reopen the selected snapshot and verify your case history. If there are no alerts, do not '
  'create a false incident; record the step as pending or review the zero-alert result.'),
 ('Understand the topology',
  'Topology',
  'Interpret the logical view correctly.',
  '1. Open Topology and compare the displayed addresses with the Assets inventory.\n'
  '2. Check the collection segment and neighbour states.\n'
  '\n'
  'Check: You understand that the graph shows inferred logical grouping, not verified physical links, '
  'switch ports, routes or traffic flows. Stale neighbours may no longer be online.'),
 ('Monitor changes',
  'Collection',
  'Observe changes over time.',
  '1. Select the authorised adapter. Enable baseline comparison if ready and optionally enable Write '
  'private SIEM JSONL events.\n'
  '2. Set Passive interval (min) to 5, or another suitable interval.\n'
  '3. Click Start monitoring and confirm the scope. Keep the application open and review new evidence '
  'snapshots.\n'
  '4. Click Stop monitoring when finished.\n'
  '\n'
  'Check: A subsequent passive collection is saved. Monitoring does not repeat active service scans. '
  'Repeated observations are not deduplicated incidents. A network configuration change can stop '
  'monitoring and require fresh authorisation.'),
 ('Preserve and export evidence',
  'Evidence',
  'Review historical records and preserve investigation context.',
  '1. Stop monitoring and let the current collection finish.\n'
  '2. Open Evidence, click Refresh archive, select a snapshot and click Load selected.\n'
  '3. Check the historical evidence status and any local SHA-256 integrity result. Legacy snapshots may '
  'have no stored hash.\n'
  '4. Click Export alerts CSV to save alerts and case notes locally, or Open reports folder to review '
  'evidence files.\n'
  '\n'
  'Check: A historical snapshot loads and the export exists. A local hash is not a signed chain of '
  'custody; it does not protect against someone modifying both the evidence and hash.'),
 ('Connect SIEM output',
  'SIEM',
  'Verify local event generation and understand the external integration.',
  '1. In Collection, enable Write private SIEM JSONL events before collecting. Run a permitted '
  'collection.\n'
  '2. Open SIEM and click Open SIEM log if present. Check that new JSON Lines events were written '
  'locally.\n'
  '3. For a real Wazuh integration, follow the displayed localfile configuration and SIEM-WAZUH.md with '
  'an authorised, enrolled agent and running manager. Verify receipt at the manager separately.\n'
  '\n'
  'Check: Local JSONL generation is verified. Do not claim Wazuh ingestion unless you have verified the '
  'events there. The application itself does not transmit events to Wazuh.'),
 ('Finish and share safely',
  'Overview',
  'Review results and prepare your portfolio evidence.',
  '1. Review the latest collection status, actual counts, findings and limits of visibility.\n'
  '2. Verify any completed acceptance tests and clearly record untested functions.\n'
  '3. Before publishing, redact actual IP/MAC addresses, hostnames, usernames, gateway/DNS details, '
  'software versions and private findings. Inspect staged Git files; ignore rules are not encryption '
  'and do not remove tracked files.\n'
  '4. Explain your own investigation decisions and the limitations of the tool in your Loom recording.\n'
  '\n'
  'Check: Only verified results are reported. Network Guardian is a portfolio prototype, not a '
  'production SIEM or comprehensive scanner.'))
GUIDE_PROGRESS = ROOT / 'data' / 'walkthrough_progress.json'

def load_guide_progress(path):
    """Read only non-sensitive tutorial state; tolerate missing or damaged files."""
    try:
        obj = json.loads(path.read_text(encoding='utf-8'))
        index = obj.get('step', 0)
        completed = obj.get('completed', [])
        if type(index) is not int or not 0 <= index < len(GUIDE_STEPS):
            index = 0
        if not isinstance(completed, list):
            completed = []
        return index, {v for v in completed if type(v) is int and 0 <= v < len(GUIDE_STEPS)}
    except (OSError, ValueError, AttributeError, TypeError):
        return 0, set()


def font(size=10,bold=False):
    return wx.Font(size,wx.FONTFAMILY_SWISS,wx.FONTSTYLE_NORMAL,wx.FONTWEIGHT_BOLD if bold else wx.FONTWEIGHT_NORMAL,faceName='Segoe UI')


def color(widget,bg=BG,fg=TEXT):
    widget.SetBackgroundColour(bg); widget.SetForegroundColour(fg); widget.SetFont(font()); return widget


def label(parent,text='',size=10,bold=False,fg=TEXT):
    w=wx.StaticText(parent,label=text); w.SetForegroundColour(fg); w.SetFont(font(size,bold)); return w


class FlowLabel(wx.StaticText):
    """Rewrap the original text, never an already wrapped copy."""
    def __init__(self,parent,text='',size=10,bold=False,fg=MUTED):
        super().__init__(parent,label=text)
        self.raw_text=text; self.wrap_width=None
        self.SetForegroundColour(fg); self.SetFont(font(size,bold))
        self.SetMinSize((1,-1))

    def SetLabel(self,text):
        text=str(text)
        if text==self.raw_text: return
        self.raw_text=text
        width=self.wrap_width; self.wrap_width=None
        super().SetLabel(self.raw_text)
        if width is not None: self.reflow(width)

    def reflow(self,width):
        width=max(80,int(width))
        if width==self.wrap_width: return
        self.wrap_width=width
        super().SetLabel(self.raw_text)
        self.Wrap(self.wrap_width)
        self.InvalidateBestSize()
        self.SetMinSize((1,self.GetBestSize().height))


class AdaptiveRow(wx.BoxSizer):
    """Use the same controls in a horizontal row or vertical stack."""
    def __init__(self,breakpoint=680):
        super().__init__(wx.HORIZONTAL)
        self.breakpoint=breakpoint; self.original=None; self.stacked=False

    def reflow(self,width):
        if self.original is None:
            self.original=[(item,item.GetFlag(),item.GetBorder(),item.GetProportion()) for item in self.GetChildren()]
        stacked=width<self.breakpoint
        if stacked==self.stacked: return
        self.stacked=stacked
        self.SetOrientation(wx.VERTICAL if stacked else wx.HORIZONTAL)
        for item,flags,border,proportion in self.original:
            if stacked:
                item.SetFlag(wx.EXPAND|wx.BOTTOM); item.SetBorder(max(5,border)); item.SetProportion(0)
            else:
                item.SetFlag(flags); item.SetBorder(border); item.SetProportion(proportion)


class ResponsivePage(wx.ScrolledWindow):
    def __init__(self,parent):
        super().__init__(parent,style=wx.VSCROLL|wx.HSCROLL|wx.TAB_TRAVERSAL)
        self.SetScrollRate(12,12); self.SetMinSize((1,1))
        self.rows=[]; self.labels=[]; self._reflowing=False

    def flow_label(self,parent,text,size=10,bold=False,fg=MUTED,inset=48):
        w=FlowLabel(parent,text,size,bold,fg); self.labels.append((w,inset)); return w

    def row(self,breakpoint=680):
        row=AdaptiveRow(breakpoint); self.rows.append(row); return row

    def reflow(self):
        if self._reflowing: return
        self._reflowing=True
        try:
            size=self.GetClientSize()
            # Reserve room for a vertical scrollbar before deciding breakpoints.
            width=max(1,self.ToDIP(size.width)-18)
            for row in self.rows: row.reflow(width)
            for w,inset in self.labels: w.reflow(self.FromDIP(max(1,width-inset)))
            if hasattr(self,'metric_grid'):
                columns=5 if width>=1000 else 3 if width>=660 else 2 if width>=380 else 1
                if self.metric_grid.GetCols()!=columns:
                    self.metric_grid.SetCols(columns)
            if hasattr(self,'overview_middle'):
                stack=width<740
                middle=self.overview_middle
                orientation=wx.VERTICAL if stack else wx.HORIZONTAL
                if middle.GetOrientation()!=orientation: middle.SetOrientation(orientation)
                if hasattr(self,'severity_label'):
                    chart_width=width-40 if stack else int((width-50)*.4)
                    self.severity_label.reflow(self.FromDIP(max(100,chart_width-36)))
                    chart=self.severity_label.GetParent()
                    chart.SetMinSize((self.FromDIP(200),max(self.FromDIP(255),chart.GetSizer().GetMinSize().height)))
                for i,item in enumerate(middle.GetChildren()):
                    item.SetFlag(wx.EXPAND | (wx.BOTTOM if stack and i==0 else wx.RIGHT if i==0 else 0))
                    item.SetBorder(10 if i==0 else 0)
                    item.SetProportion(1 if stack else 2+i)
            sizer=self.GetSizer()
            if sizer:
                # Grow with the client area; scroll rather than squeeze controls below their minima.
                minimum=sizer.GetMinSize()
                target=(max(size.width,minimum.width),max(size.height,minimum.height))
                virtual=self.GetVirtualSize()
                if (virtual.width,virtual.height)!=target:
                    self.SetVirtualSize(target)
                self.Layout()
        finally: self._reflowing=False


def button(parent,text,handler,primary=False):
    w=wxbuttons.GenButton(parent,label=text,style=wx.BORDER_NONE); w.SetFont(font(10,primary)); w.SetBackgroundColour(ACCENT if primary else '#e5edf1'); w.SetForegroundColour('#ffffff' if primary else TEXT); w.SetMinSize(parent.FromDIP((max(96,len(text)*8+22),34))); w.Bind(wx.EVT_BUTTON,handler); return w


def text_box(parent,value='',multi=False,readonly=False):
    style=(wx.TE_MULTILINE if multi else 0)|(wx.TE_READONLY if readonly else 0)
    w=wx.TextCtrl(parent,value=value,style=style); color(w,PANEL); w.SetMinSize(parent.FromDIP((100,100 if multi else -1))); return w


def fmt(v):
    if v is None or v=='': return '—'
    if isinstance(v,list): return ', '.join(map(str,v)) or '—'
    return str(v)


class Table(wx.ListCtrl):
    def __init__(self,parent,columns):
        super().__init__(parent,style=wx.LC_REPORT|wx.LC_SINGLE_SEL|wx.BORDER_SIMPLE)
        color(self,PANEL); self.SetMinSize(parent.FromDIP((120,220))); self.columns=columns; self.records=[]; self.visible=[]
        self.query=''; self.sort_column=None; self.reverse=False; self.count_label=None
        for i,(key,title,width) in enumerate(columns): self.InsertColumn(i,title,width=parent.FromDIP(width))
        self.Bind(wx.EVT_LIST_COL_CLICK,self.sort_clicked)

    def sort_clicked(self,event):
        col=event.GetColumn()
        if self.sort_column==col: self.reverse=not self.reverse
        else: self.sort_column=col; self.reverse=False
        self.display(self.records)

    def display(self,records,query=None):
        self.records=list(records)
        if query is not None: self.query=query
        q=self.query.strip().casefold()
        rows=[r for r in self.records if not q or q in ' '.join(str(v) for v in r.values()).casefold()]
        if self.sort_column is not None:
            key=self.columns[self.sort_column][0]
            def sort_key(row):
                v=row.get(key)
                if key=='severity': return (0,list(COLORS).index(v) if v in COLORS else 99)
                if isinstance(v,(int,float)): return (0,v)
                if key in ('ip',):
                    try: return (0,int(ipaddress.ip_address(v)))
                    except (ValueError,TypeError): pass
                return (1,fmt(v).casefold())
            rows.sort(key=sort_key,reverse=self.reverse)
        self.Freeze()
        try:
            self.DeleteAllItems(); self.visible=[]
            for record in rows:
                n=self.InsertItem(self.GetItemCount(),fmt(record.get(self.columns[0][0])))
                for i,(key,_,__) in enumerate(self.columns[1:],1): self.SetItem(n,i,fmt(record.get(key)))
                self.SetItemTextColour(n,COLORS.get(record.get('severity'),TEXT))
                self.SetItemBackgroundColour(n,PANEL if n%2==0 else STRIPE); self.visible.append(record)
        finally: self.Thaw()
        if self.count_label is not None: self.count_label.SetLabel(f'{len(rows):,} of {len(self.records):,} records')

    def selected(self):
        i=self.GetFirstSelected()
        return self.visible[i] if 0<=i<len(self.visible) else None


class Topology(wx.Panel):
    def __init__(self,parent):
        super().__init__(parent); self.SetBackgroundStyle(wx.BG_STYLE_PAINT); self.snapshot=None
        self.Bind(wx.EVT_PAINT,self.paint); self.Bind(wx.EVT_SIZE,lambda e:(self.Refresh(),e.Skip()))

    def paint(self,event):
        dc=wx.AutoBufferedPaintDC(self); dc.SetBackground(wx.Brush(PANEL)); dc.Clear(); dc.SetFont(font(10)); dc.SetTextForeground(TEXT)
        w,h=self.GetClientSize()
        if not self.snapshot:
            dc.DrawText('Collect live evidence to display an observed topology.',20,25); return
        context=self.snapshot['context']; gateway=fmt(context.get('gateways')); assets=self.snapshot['assets']; unique={}
        for a in assets: unique.setdefault(a['ip'],a)
        nodes=list(unique.values()); cols=max(1,min(4,w//200)); shown=nodes[:min(24,cols*max(0,(h-147)//48))]
        dc.SetFont(font(11,True)); dc.DrawText('Logical view • not physical links' if w<530 else 'Logical view • inferred shared segment, not physical links',18,15)
        dc.SetFont(font(9)); dc.SetTextForeground(MUTED); dc.DrawText(f'{len(nodes)} observed • showing {len(shown)} • cache may be stale' if w<530 else f'{len(nodes)} observed IP addresses • showing {len(shown)} • cached entries may be stale',18,40)
        def box(x,y,bw,bh,heading,sub,accent=False):
            dc.SetPen(wx.Pen(ACCENT if accent else BORDER)); dc.SetBrush(wx.Brush('#e3f2f4' if accent else BG)); dc.DrawRoundedRectangle(x,y,bw,bh,7)
            def fit(text):
                text=str(text)
                if dc.GetTextExtent(text).width<=bw-18: return text
                while text and dc.GetTextExtent(text+'…').width>bw-18: text=text[:-1]
                return text+'…'
            dc.SetTextForeground(TEXT); dc.SetFont(font(10,True)); dc.DrawText(fit(heading),x+9,y+7)
            dc.SetTextForeground(MUTED); dc.SetFont(font(9)); dc.DrawText(fit(sub),x+9,y+25)
        rootw=min(280,max(130,w-40)); rx=max(12,(w-rootw)//2)
        box(rx,65,rootw,51,'Selected IPv4 segment',gateway,True)
        cols=max(1,min(4,w//200)); bw=max(100,(w-24-(cols-1)*12)//cols)
        rows=(len(shown)+cols-1)//cols; step=max(48,min(78,(h-155)//max(rows,1)))
        dc.SetPen(wx.Pen(BORDER,1,wx.PENSTYLE_SHORT_DASH)); dc.DrawLine(w//2,116,w//2,133)
        for i,a in enumerate(shown):
            x=12+(i%cols)*(bw+12); y=147+(i//cols)*step
            if y+45>h: break
            dc.SetPen(wx.Pen(BORDER,1,wx.PENSTYLE_SHORT_DASH)); dc.DrawLine(w//2,133,x+bw//2,y)
            box(x,y,bw,46,a['ip'],a.get('state','Unknown'),a.get('review','').startswith('In baseline'))


class Frame(wx.Frame):
    def __init__(self,mock=False):
        super().__init__(None,title="Network Guardian 2.4 | MOCK TEST — Fictional data" if mock else "Network Guardian 2.4 | SOC Workbench")
        self.mock=mock
        self.mock_temp=tempfile.TemporaryDirectory(prefix="network_guardian_mock_") if mock else None
        area=wx.Display(0).GetClientArea(); self.SetSize((min(self.FromDIP(1440),area.width),min(self.FromDIP(900),area.height)))
        self.SetMinSize(self.FromDIP((520,380)))
        self.busy=False; self.closing=False; self.snapshot=None; self.path=None; self.cases={}; self.notes={}; self.adapters=[]; self.monitor_args=None; self.feed=None
        self.timer=wx.Timer(self); self.Bind(wx.EVT_TIMER,self.monitor_tick,self.timer); self.Bind(wx.EVT_CLOSE,self.on_close)
        self.SetBackgroundColour(BG); root=color(wx.Panel(self)); layout=wx.BoxSizer(wx.HORIZONTAL); root.SetSizer(layout)
        sidebar=color(wx.ScrolledWindow(root,style=wx.VSCROLL|wx.TAB_TRAVERSAL),NAV,NAV_TEXT); sidebar.SetScrollRate(0,12); sidebar.SetMinSize(self.FromDIP((220,1))); nav=wx.BoxSizer(wx.VERTICAL); sidebar.SetSizer(nav)
        nav.Add(label(sidebar,'NETWORK',17,True,'#ffffff'),0,wx.LEFT|wx.TOP,20)
        nav.Add(label(sidebar,'GUARDIAN',17,True,'#ffffff'),0,wx.LEFT,20)
        nav.Add(label(sidebar,'SOC WORKBENCH   /   2.4',8,True,NAV_MUTED),0,wx.LEFT|wx.TOP|wx.BOTTOM,20)
        self.nav_buttons={}; self.nav_sizer=nav; self.sidebar=sidebar
        workspace=color(wx.Panel(root)); body=wx.BoxSizer(wx.VERTICAL); workspace.SetSizer(body)
        header=color(wx.Panel(workspace),PANEL); self.header=header
        header_sizer=wx.BoxSizer(wx.VERTICAL); header.SetSizer(header_sizer); hs=wx.BoxSizer(wx.HORIZONTAL)
        self.breadcrumb=label(header,'Workspace / Overview',10,True,MUTED); hs.Add(self.breadcrumb,1,wx.ALIGN_CENTER_VERTICAL|wx.LEFT,16)
        self.compact_nav=wx.Choice(header); self.compact_nav.SetMinSize(self.FromDIP((120,-1)))
        hs.Add(self.compact_nav,1,wx.ALIGN_CENTER_VERTICAL|wx.LEFT,12); self.compact_nav.Hide()
        self.compact_nav.Bind(wx.EVT_CHOICE,lambda e:self.navigate(self.compact_nav.GetStringSelection()))
        if self.mock:
            hs.Add(button(header,'Mock test',lambda e:self.navigate('Mock test'),True),0,wx.ALL,10)
        else:
            self.mock_launch=button(header,'Mock test',self.open_mock); hs.Add(self.mock_launch,0,wx.TOP|wx.BOTTOM|wx.LEFT,10)
            hs.Add(button(header,'Guide',lambda e:self.navigate('Walkthrough')),0,wx.TOP|wx.BOTTOM|wx.LEFT,10)
            hs.Add(button(header,'Collection settings',lambda e:self.navigate('Collection'),True),0,wx.ALL,10)
        header_sizer.Add(hs,0,wx.EXPAND)
        self.head_status=FlowLabel(header,'CONTROLLED LAB  •  ILLUSTRATIVE TICKET  •  FICTIONAL DATA' if self.mock else 'NO COLLECTION',9,True,'#946000' if self.mock else MUTED)
        header_sizer.Add(self.head_status,0,wx.EXPAND|wx.LEFT|wx.RIGHT|wx.BOTTOM,12)
        body.Add(header,0,wx.EXPAND); body.Add(wx.StaticLine(workspace),0,wx.EXPAND)
        self.book=wx.Simplebook(workspace); self.book.SetMinSize((1,1)); body.Add(self.book,1,wx.EXPAND)
        layout.Add(sidebar,0,wx.EXPAND); layout.Add(workspace,1,wx.EXPAND)
        frame_sizer=wx.BoxSizer(wx.VERTICAL); frame_sizer.Add(root,1,wx.EXPAND); self.SetSizer(frame_sizer)
        self.pages={}; self.root_panel=root; self.workspace=workspace; self._compact=None; self._resize_pending=False; self._layout_running=False; self._last_frame_size=None; self._layout_timer=None
        if self.mock:
            self.nav_group('CONTROLLED LAB')
            self.build_mock_test(); self.build_overview(); self.build_alerts()
            self.nav_group('FICTIONAL INVENTORY')
            self.build_baseline(); self.build_assets()
            self.nav_group('MOCK EVIDENCE')
            self.build_mock_evidence()
        else:
            self.nav_group('OPERATIONS')
            self.build_overview(); self.build_collection(); self.build_alerts()
            self.nav_group('INVENTORY')
            self.build_assets(); self.build_services(); self.build_findings(); self.build_topology(); self.build_baseline()
            self.nav_group('EVIDENCE & INTEGRATIONS')
            self.build_archive(); self.build_siem()
            self.nav_group('HELP & LEARNING')
            self.build_walkthrough()
        nav.AddStretchSpacer(); nav.Add(label(sidebar,'OFFLINE MOCK WORKSPACE' if self.mock else 'LOCAL WORKSPACE',9,True,NAV_MUTED),0,wx.ALL,18)
        self.compact_nav.SetItems(list(self.pages))
        self.navigate('Mock test' if self.mock else 'Overview')
        self.statusbar=self.CreateStatusBar(); self.SetStatusText('Fictional data only. No live collection or SIEM.' if self.mock else 'Ready. Select an authorised network. No data is sent by default.')
        self.Centre()
        # Only the top-level window schedules resize work. Child size events
        # generated by sizers must never enqueue another layout pass.
        self.Bind(wx.EVT_SIZE,self.on_resize)
        self.request_reflow()
        if not self.mock: wx.CallAfter(self.refresh_adapters,None)

    def on_resize(self,event):
        event.Skip()
        if event.GetEventObject() is not self or self._layout_running or self.closing:
            return
        size=self.GetClientSize()
        key=(size.width,size.height)
        if key!=self._last_frame_size:
            self._last_frame_size=key
            self.request_reflow()

    def request_reflow(self):
        # Coalesce repeated requests into one delayed pass, allowing paint and
        # input events to run between layout changes.
        if self._resize_pending or self._layout_running or self.closing:
            return
        self._resize_pending=True
        self._layout_timer=wx.CallLater(80,self.reflow)

    def reflow(self):
        self._resize_pending=False
        if self.closing or self._layout_running: return
        self._layout_running=True
        try:
            size=self.GetClientSize()
            if size.width<100 or size.height<100: return
            self._last_frame_size=(size.width,size.height)
            compact=self.ToDIP(size.width)<1000
            changed=compact!=self._compact
            if changed:
                self._compact=compact
                self.sidebar.Show(not compact)
                self.breadcrumb.Show(not compact)
                self.compact_nav.Show(compact)
                if not self.mock: self.mock_launch.Show(not compact)
            self.Layout()
            self.root_panel.Layout()
            self.workspace.Layout()
            self.head_status.reflow(max(self.FromDIP(100),self.header.GetClientSize().width-self.FromDIP(24)))
            self.header.Layout()
            self.workspace.Layout()
            if changed and not compact:
                self.sidebar.Layout()
                self.sidebar.FitInside()
            index=self.book.GetSelection()
            if index!=wx.NOT_FOUND:
                self.book.GetPage(index).reflow()
        finally:
            self._layout_running=False

    def nav_group(self,title):
        self.nav_sizer.Add(label(self.sidebar,title,8,True,NAV_MUTED),0,wx.LEFT|wx.TOP|wx.BOTTOM,12)

    def navigate(self,title):
        if title not in self.pages: return
        self.book.ChangeSelection(self.pages[title]); self.breadcrumb.SetLabel('Workspace / '+title)
        self.compact_nav.SetStringSelection(title)
        for name,widget in self.nav_buttons.items():
            widget.SetBackgroundColour(NAV_ACTIVE if name==title else NAV); widget.Refresh()
        self.request_reflow()

    def page(self,title,subtitle):
        p=color(ResponsivePage(self.book)); s=wx.BoxSizer(wx.VERTICAL); p.SetSizer(s)
        s.Add(label(p,title,22,True),0,wx.LEFT|wx.RIGHT|wx.TOP,20)
        intro=p.flow_label(p,subtitle); s.Add(intro,0,wx.EXPAND|wx.ALL,20)
        self.pages[title]=self.book.GetPageCount(); self.book.AddPage(p,title)
        nav=wxbuttons.GenButton(self.sidebar,label=title,style=wx.BORDER_NONE)
        nav.SetFont(font(11)); nav.SetBackgroundColour(NAV); nav.SetForegroundColour(NAV_TEXT); nav.SetMinSize(self.FromDIP((-1,32)))
        nav.Bind(wx.EVT_BUTTON,lambda e,t=title:self.navigate(t)); self.nav_buttons[title]=nav
        self.nav_sizer.Add(nav,0,wx.EXPAND|wx.LEFT|wx.RIGHT,8)
        return p,s

    def open_mock(self,event):
        try:
            subprocess.Popen([sys.executable,str(Path(__file__).resolve()),'--mock'],cwd=str(ROOT))
        except OSError as ex:
            self.message('Could not launch the offline mock workspace: '+str(ex),True)

    def build_mock_test(self):
        from mock_lab import fixtures
        p,s=self.page('Mock test','Illustrative SOC handover: “Unknown device. Investigate.” Compare two complete fictional inventories. No live data is used.')
        bar=p.row(550)
        bar.Add(button(p,'Run mock test',self.run_mock_test,True),0,wx.RIGHT,8)
        bar.Add(button(p,'View investigations',lambda e:self.navigate('Investigations')),0)
        s.Add(bar,0,wx.EXPAND|wx.LEFT|wx.RIGHT|wx.BOTTOM,20)
        cols=[('hostname','Device',150),('ip','IP address',110),('mac','MAC',145),('owner','Owner',105)]
        row=p.row(1050)
        baseline,observed=fixtures()
        for title,records in [('Approved inventory • 5 records',baseline),('Observed inventory • 5 records',observed)]:
            card=color(wx.Panel(p),PANEL); cs=wx.BoxSizer(wx.VERTICAL); card.SetSizer(cs)
            cs.Add(label(card,title,12,True),0,wx.ALL,10)
            table=Table(card,cols); table.SetMinSize(self.FromDIP((120,155))); table.display(records.values()); cs.Add(table,1,wx.EXPAND|wx.LEFT|wx.RIGHT|wx.BOTTOM,10)
            row.Add(card,1,wx.EXPAND|wx.ALL,4)
        s.Add(row,1,wx.EXPAND|wx.LEFT|wx.RIGHT|wx.BOTTOM,16)
        self.mock_result=FlowLabel(p,'Ready. Run the actual offline detection engine to calculate the differences.',11,True,ACCENT)
        p.labels.append((self.mock_result,48)); s.Add(self.mock_result,0,wx.EXPAND|wx.LEFT|wx.RIGHT|wx.BOTTOM,20)
        note=p.flow_label(p,'Treat unknown authorisation as unresolved. Verify IT approval, review the missing printer separately and check the workstation lease history. All addresses and device names are invented.')
        s.Add(note,0,wx.EXPAND|wx.LEFT|wx.RIGHT|wx.BOTTOM,20)
        self.baseline_fixture=list(baseline.values())

    def build_mock_evidence(self):
        p,s=self.page('Evidence','Mock snapshot and analyst notes are isolated in this session. Export a labelled copy if you want to retain it.')
        self.mock_evidence_text=text_box(p,'Run the mock test first.',True,True); s.Add(self.mock_evidence_text,1,wx.EXPAND|wx.ALL,14)
        s.Add(button(p,'Export mock evidence JSON',self.export_mock,True),0,wx.ALIGN_RIGHT|wx.ALL,14)

    def run_mock_test(self,event):
        from mock_lab import run_mock
        try:
            snapshot=run_mock()
            path=Path(self.mock_temp.name)/('mock_'+snapshot['timestamp'].replace(':','').replace('.','')+'_evidence.json')
            write_json(path,snapshot)
        except Exception as ex:
            self.message('Mock test did not complete: '+str(ex),True); return
        self.snapshot=snapshot; self.path=path; self.cases={}; self.notes={}
        summary=snapshot['summary']
        for key,value in [('approved',summary['approved_assets']),('observed',summary['observed_assets']),('active',summary['matched_assets']),('alerts',summary['alerts_generated']),('findings',summary['missing_devices'])]: self.metrics[key].SetLabel(str(value))
        counts={k:sum(a['severity']==k for a in snapshot['alerts']) for k in COLORS}
        self.severity_caption.SetLabel('Calculated offline asset alerts')
        for k,(bar,n) in self.bars.items():
            bar.SetValue(round(100*counts[k]/max(1,len(snapshot['alerts'])))); n.SetLabel(str(counts[k]))
        result=('PASS' if summary['passed'] else 'CHECK FAILED')+f" — {summary['matched_checks']}/3 expected detections; {summary['alerts_generated']} total alerts"
        self.mock_result.SetLabel(result)
        self.overview.SetValue('CONTROLLED LAB — ILLUSTRATIVE TICKET\nUnknown device. Investigate.\n\n'+result+'\n\n'+
            'Approved: 5 | Observed: 5 | Four MAC matches\n'+
            'Expected scenario: one unfamiliar device; check IT approval / change record.\n'+
            'Missing printer: verify availability separately.\n'+
            'Changed workstation IP: check DHCP lease history.\n\n'+
            'Complete fictional fixture only. Missing-device alerts remain suppressed in partial live collections. No actual incident, scanning, service assessment or SIEM ingestion.')
        self.assets.display(snapshot['assets']); self.baseline.display(snapshot['baseline']); self.render_alerts()
        self.asset_detail.SetValue('Select a fictional asset.')
        self.mock_evidence_text.SetValue('MOCK EVIDENCE — FICTIONAL DATA\n'+result+'\nSHA-256: '+digest(path)+'\n\n'+json.dumps(snapshot,indent=2,ensure_ascii=False))
        self.SetStatusText(result+' • No network collection'); self.request_reflow()

    def export_mock(self,event):
        if not self.snapshot: self.message('Run the mock test first.'); return
        with wx.FileDialog(self,'Save fictional evidence',defaultFile='Network-Guardian-MOCK-evidence.json',wildcard='JSON (*.json)|*.json',style=wx.FD_SAVE|wx.FD_OVERWRITE_PROMPT) as dlg:
            if dlg.ShowModal()!=wx.ID_OK: return
            try:
                write_json(Path(dlg.GetPath()),{'mode':'mock','snapshot':self.snapshot,'original_snapshot_sha256':digest(self.path),'case_updates':self.cases,'asset_context':self.notes})
            except OSError as ex: self.message(ex,True); return
        self.SetStatusText('Labelled mock evidence exported. No live files included.')

    def build_collection(self):
        p,s=self.page('Collection','Configure a permitted local network and collect evidence using passive or active methods.')
        controls=color(wx.Panel(p),PANEL); cs=wx.BoxSizer(wx.VERTICAL); controls.SetSizer(cs)
        row=p.row(); self.adapter=wx.Choice(controls); self.adapter.SetMinSize(self.FromDIP((150,-1))); row.Add(label(controls,'Adapter'),0,wx.ALIGN_CENTER_VERTICAL|wx.RIGHT,7); row.Add(self.adapter,1,wx.RIGHT,8)
        self.refresh=button(controls,'Refresh adapters',self.refresh_adapters); row.Add(self.refresh,0,wx.RIGHT,8)
        self.compare=wx.CheckBox(controls,label='Compare verified baseline'); self.compare.SetValue((ROOT/'data/live_baseline.csv').is_file()); self.compare.SetForegroundColour(TEXT); cs.Add(row,0,wx.EXPAND|wx.ALL,12)
        row=p.row(); row.Add(self.compare,0,wx.ALIGN_CENTER_VERTICAL|wx.RIGHT,12)
        self.passive_btn=button(controls,'Collect & review',self.passive,True); row.Add(self.passive_btn,0); cs.Add(row,0,wx.EXPAND|wx.ALL,8)
        row=p.row(); row.Add(label(controls,'Authorised CIDR'),0,wx.ALIGN_CENTER_VERTICAL|wx.RIGHT,8); self.scope=text_box(controls); self.scope.SetHint('Local /24 or narrower'); row.Add(self.scope,1,wx.RIGHT,8); self.scope_btn=button(controls,'Use adapter scope',self.suggest_scope); row.Add(self.scope_btn,0,wx.RIGHT,8)
        self.services=wx.CheckBox(controls,label='TCP services + assessment'); self.services.SetForegroundColour(TEXT); cs.Add(row,0,wx.EXPAND|wx.ALL,12)
        row=p.row(); row.Add(self.services,0,wx.ALIGN_CENTER_VERTICAL|wx.RIGHT,8)
        self.active_btn=button(controls,'Active discovery',self.active,True); row.Add(self.active_btn,0,wx.RIGHT,8); self.feed_btn=button(controls,'NVD feed…',self.choose_feed); row.Add(self.feed_btn,0); cs.Add(row,0,wx.EXPAND|wx.LEFT|wx.RIGHT|wx.BOTTOM,8)
        row=p.row(); self.interval=wx.SpinCtrl(controls,min=1,max=60,initial=5); row.Add(label(controls,'Passive interval (min)'),0,wx.ALIGN_CENTER_VERTICAL|wx.RIGHT,8); row.Add(self.interval,0,wx.RIGHT,8)
        self.monitor_btn=button(controls,'Start monitoring',self.toggle_monitor); row.Add(self.monitor_btn,0,wx.RIGHT,12); self.siem=wx.CheckBox(controls,label='Write private SIEM JSONL events'); self.siem.SetForegroundColour(TEXT); row.Add(self.siem,0,wx.ALIGN_CENTER_VERTICAL|wx.RIGHT,10)
        cs.Add(row,0,wx.EXPAND|wx.ALL,12)
        self.feed_label=p.flow_label(controls,'NVD feed: not selected',9,inset=88); cs.Add(self.feed_label,0,wx.EXPAND|wx.ALL,12)
        s.Add(controls,0,wx.EXPAND|wx.LEFT|wx.RIGHT,20)
        s.Add(label(p,'Collection scope & evidence',12,True),0,wx.ALL,20)
        note=p.flow_label(p,'Passive collection reads the Windows neighbour cache. Active discovery sends Nmap probes only after confirmation.\nMonitoring uses the selected authorised adapter and runs while the application is open.\nNVD results are investigation candidates, not confirmed vulnerabilities.',10,False,MUTED)
        s.Add(note,0,wx.EXPAND|wx.LEFT|wx.RIGHT|wx.BOTTOM,20)
        s.AddStretchSpacer()

    def build_overview(self):
        p,s=self.page('Overview','Controlled offline comparison • illustrative ticket, not a real incident' if self.mock else 'Asset visibility, collection quality and security findings')
        row=wx.GridSizer(0,5,0,0); p.metric_grid=row; self.metrics={}
        for key,title in ([('approved','Approved assets'),('observed','Observed assets'),('active','MAC matches'),('alerts','Asset alerts'),('findings','Missing assets')] if self.mock else [('approved','Approved assets'),('observed','Observed assets'),('active','Responsive IPs'),('alerts','Asset alerts'),('findings','Findings')]):
            card=color(wx.Panel(p),PANEL); cs=wx.BoxSizer(wx.VERTICAL); card.SetSizer(cs)
            cs.Add(label(card,title,10,True,MUTED),0,wx.ALL,12); n=label(card,'—',27,True,TEXT); cs.Add(n,0,wx.LEFT|wx.BOTTOM,14); self.metrics[key]=n; row.Add(card,0,wx.EXPAND|wx.ALL,5)
        s.Add(row,0,wx.EXPAND|wx.LEFT|wx.RIGHT,15)
        middle=wx.BoxSizer(wx.HORIZONTAL); p.overview_middle=middle
        panel=color(wx.Panel(p),PANEL); ps=wx.BoxSizer(wx.VERTICAL); panel.SetSizer(ps)
        ps.Add(label(panel,'Alert severity',13,True),0,wx.ALL,14)
        self.severity_caption=FlowLabel(panel,'Awaiting evidence',9); p.severity_label=self.severity_caption; ps.Add(self.severity_caption,0,wx.EXPAND|wx.LEFT|wx.RIGHT|wx.BOTTOM,14)
        self.bars={}
        for level in COLORS:
            line=wx.BoxSizer(wx.HORIZONTAL); name=label(panel,level,9,True,COLORS[level]); name.SetMinSize(self.FromDIP((95,-1))); line.Add(name,0,wx.ALIGN_CENTER_VERTICAL|wx.RIGHT,6)
            bar=wx.Gauge(panel,range=100,size=(-1,13)); line.Add(bar,1,wx.ALIGN_CENTER_VERTICAL|wx.RIGHT,10)
            count=label(panel,'—',10,True); count.SetMinSize(self.FromDIP((42,-1))); line.Add(count,0,wx.ALIGN_CENTER_VERTICAL); self.bars[level]=(bar,count)
            ps.Add(line,0,wx.EXPAND|wx.LEFT|wx.RIGHT|wx.BOTTOM,12)
        ps.AddStretchSpacer(); panel.SetMinSize(self.FromDIP((200,255))); middle.Add(panel,2,wx.EXPAND|wx.RIGHT,10)
        context=color(wx.Panel(p),PANEL); cx=wx.BoxSizer(wx.VERTICAL); context.SetSizer(cx)
        cx.Add(label(context,'Collection details',13,True),0,wx.ALL,14)
        self.overview=text_box(context,'Run the mock test to display calculated results.' if self.mock else 'No collection performed. Open Collection to start.',True,True); cx.Add(self.overview,1,wx.EXPAND|wx.LEFT|wx.RIGHT|wx.BOTTOM,12)
        context.SetMinSize(self.FromDIP((200,245))); middle.Add(context,3,wx.EXPAND); s.Add(middle,1,wx.EXPAND|wx.ALL,20)
        s.Add(p.flow_label(p,'Fictional complete snapshot  •  Missing does not prove offline  •  No network probes' if self.mock else 'Partial visibility  •  Alerts require analyst verification  •  Private evidence remains local by default',9),0,wx.EXPAND|wx.LEFT|wx.RIGHT|wx.BOTTOM,20)

    def add_table(self,p,s,columns,search=True):
        toolbar=p.row(420)
        if search:
            f=wx.SearchCtrl(p); f.SetMinSize(self.FromDIP((110,-1))); f.SetDescriptiveText('Search all fields'); toolbar.Add(f,1,wx.ALIGN_CENTER_VERTICAL|wx.RIGHT,12)
        else: pass
        count=label(p,'0 records',10,False,MUTED); toolbar.Add(count,0,wx.ALIGN_CENTER_VERTICAL)
        s.Add(toolbar,0,wx.EXPAND|wx.LEFT|wx.RIGHT|wx.BOTTOM,20)
        t=Table(p,columns); t.count_label=count; s.Add(t,1,wx.EXPAND|wx.LEFT|wx.RIGHT|wx.BOTTOM,20)
        if search: f.Bind(wx.EVT_TEXT,lambda e:t.display(t.records,f.GetValue()))
        return t

    def build_assets(self):
        p,s=self.page('Assets','MAC matches are provisional; vendor prefixes are not verified device manufacturers.')
        self.assets=self.add_table(p,s,[('ip','IP address',128),('review','Baseline status',158),('hostname','Hostname',140),('vendor','MAC vendor',180),('state','State',115),('mac','MAC address',155),('owner','Owner',115),('source','Source',155)])
        self.asset_detail=text_box(p,'Select an asset to review evidence.',True,True); self.asset_detail.SetMinSize(self.FromDIP((100,100))); s.Add(self.asset_detail,0,wx.EXPAND|wx.LEFT|wx.RIGHT,14)
        self.assets.Bind(wx.EVT_LIST_ITEM_SELECTED,self.show_asset); s.Add(button(p,'Edit analyst asset context',self.edit_asset),0,wx.ALIGN_RIGHT|wx.ALL,14)

    def build_alerts(self):
        p,s=self.page('Investigations','Prioritise, document and escalate. Alerts are not confirmed incidents.')
        self.alerts=self.add_table(p,s,[('severity','Severity',110),('event','Detection',170),('ip','IP',135),('mac','MAC',150),('case_status','Case status',210),('analyst','Analyst',130),('description','Evidence',350)])
        self.alert_detail=text_box(p,'Select an alert.',True,True); self.alert_detail.SetMinSize(self.FromDIP((100,80))); s.Add(self.alert_detail,0,wx.EXPAND|wx.LEFT|wx.RIGHT,14)
        row=p.row(620); self.case_status=wx.Choice(p,choices=STATUS); self.case_status.SetSelection(0); self.analyst=text_box(p); self.analyst.SetHint('Assigned analyst'); row.Add(self.case_status,0,wx.RIGHT,8); row.Add(self.analyst,1,wx.RIGHT,8); row.Add(button(p,'Save case update',self.save_case,True),0); s.Add(row,0,wx.EXPAND|wx.ALL,14)
        self.case_notes=text_box(p,'',True); self.case_notes.SetHint('Evidence, investigation actions, verdict and escalation rationale'); self.case_notes.SetMinSize(self.FromDIP((100,80))); s.Add(self.case_notes,0,wx.EXPAND|wx.LEFT|wx.RIGHT|wx.BOTTOM,14); self.alerts.Bind(wx.EVT_LIST_ITEM_SELECTED,self.show_alert)

    def build_services(self):
        p,s=self.page('Services','Only open TCP ports observed in the bounded Nmap assessment. Names may be inferred, not verified.')
        self.service_table=self.add_table(p,s,[('ip','IP',130),('port','Port',65),('protocol','Protocol',80),('service','Service',140),('product','Product',200),('version','Version',130),('method','Method',90),('confidence','Confidence',90),('cpes','CPE evidence',350)])

    def build_findings(self):
        p,s=self.page('Assessment','Exposure review and exact-version CVE candidates. Validate applicability before escalation.')
        self.findings=self.add_table(p,s,[('severity','Priority',100),('ip','IP',125),('port','Port',65),('type','Type',145),('title','Finding',200),('status','Status',170),('evidence','Evidence',350),('action','Recommended review',400)])
        self.finding_detail=text_box(p,'Select a finding.',True,True); self.finding_detail.SetMinSize(self.FromDIP((100,110))); s.Add(self.finding_detail,0,wx.EXPAND|wx.ALL,14)
        self.findings.Bind(wx.EVT_LIST_ITEM_SELECTED,lambda e:self.finding_detail.SetValue('\n'.join(f'{k.replace("_"," ").title()}: {fmt(v)}' for k,v in (self.findings.selected() or {}).items())))

    def build_topology(self):
        p,s=self.page('Topology','Observed addresses grouped by collection segment. Does not establish switch links or traffic flows.')
        self.topology=Topology(p); self.topology.SetMinSize(self.FromDIP((160,380))); s.Add(self.topology,1,wx.EXPAND|wx.ALL,14)

    def build_baseline(self):
        p,s=self.page('Baseline','Approved inventory supplied by the operator; never automatically approve an unfamiliar device.')
        self.baseline=self.add_table(p,s,[('ip','Expected IP',150),('mac','MAC',180),('hostname','Hostname',180),('owner','Owner',160)])
        if not self.mock: s.Add(button(p,'Open private baseline CSV',self.open_baseline),0,wx.ALIGN_RIGHT|wx.ALL,14)

    def build_archive(self):
        p,s=self.page('Evidence','Private run snapshots, SHA-256 integrity checks and separate analyst updates.')
        self.archive=self.add_table(p,s,[('file','Evidence snapshot',390),('modified','Modified (UTC)',230),('size','Bytes',110)],False)
        row=p.row(760); row.Add(button(p,'Refresh archive',lambda e:self.refresh_archive()),0,wx.RIGHT,8); row.Add(button(p,'Load selected',self.load_archive),0,wx.RIGHT,8); row.Add(button(p,'Export alerts CSV',self.export_csv),0,wx.RIGHT,8); row.Add(button(p,'Open reports folder',lambda e:os.startfile(ROOT/'reports')),0); s.Add(row,0,wx.EXPAND|wx.ALL,14)
        self.refresh_archive()

    def build_siem(self):
        p,s=self.page('SIEM','Local JSON Lines connector for Wazuh or another authorised log collector.')
        path=ROOT/'reports/guardian_events.jsonl'; self.siem_text=text_box(p,'',True,True); self.siem_text.SetMinSize(self.FromDIP((120,260))); s.Add(self.siem_text,1,wx.EXPAND|wx.ALL,14)
        self.siem_text.SetValue(f'Enable “Write private SIEM JSONL events” before collection.\n\nLocal log: {path}\n\nWazuh agent ossec.conf: insert within <ossec_config>\n\n<localfile>\n  <location>{escape(str(path))}</location>\n  <log_format>json</log_format>\n</localfile>\n\nRestart the authorised agent and verify event ingestion at the manager. See included SIEM-WAZUH.md for rules and validation. No external delivery is performed by this application.\n\nRepeated collections emit repeated observations, not deduplicated incidents. Logs contain network identifiers; configure access controls and retention.')
        s.Add(button(p,'Open SIEM log if present',lambda e:self.open_siem()),0,wx.ALIGN_RIGHT|wx.ALL,14)

    def build_walkthrough(self):
        p,s=self.page('Walkthrough','Learn by working through your own live evidence. Open each workspace, follow the instructions, then mark the step complete yourself.')
        self.guide_index,self.guide_completed=load_guide_progress(GUIDE_PROGRESS)
        card=color(wx.Panel(p),PANEL); cs=wx.BoxSizer(wx.VERTICAL); card.SetSizer(cs)
        self.guide_count=label(card,'',10,True,ACCENT); cs.Add(self.guide_count,0,wx.EXPAND|wx.ALL,12)
        self.guide_gauge=wx.Gauge(card,range=len(GUIDE_STEPS)); cs.Add(self.guide_gauge,0,wx.EXPAND|wx.LEFT|wx.RIGHT|wx.BOTTOM,12)
        self.guide_choice=wx.Choice(card,choices=[f'{i+1:02d} | {step[0]}' for i,step in enumerate(GUIDE_STEPS)])
        self.guide_choice.SetMinSize(self.FromDIP((100,-1))); cs.Add(self.guide_choice,0,wx.EXPAND|wx.LEFT|wx.RIGHT|wx.BOTTOM,12)
        self.guide_choice.Bind(wx.EVT_CHOICE,lambda e:self.guide_go(self.guide_choice.GetSelection()))
        self.guide_title=p.flow_label(card,'',18,True,TEXT,inset=88); cs.Add(self.guide_title,0,wx.EXPAND|wx.LEFT|wx.RIGHT|wx.TOP,12)
        self.guide_intro=p.flow_label(card,'',10,False,MUTED,inset=88); cs.Add(self.guide_intro,0,wx.EXPAND|wx.ALL,12)
        self.guide_text=text_box(card,'',True,True); self.guide_text.SetMinSize(self.FromDIP((100,245))); cs.Add(self.guide_text,1,wx.EXPAND|wx.LEFT|wx.RIGHT|wx.BOTTOM,12)
        s.Add(card,1,wx.EXPAND|wx.LEFT|wx.RIGHT|wx.BOTTOM,20)
        self.guide_mark=wx.CheckBox(p,label='I have completed and reviewed this step'); self.guide_mark.SetForegroundColour(TEXT)
        self.guide_mark.Bind(wx.EVT_CHECKBOX,self.guide_toggle); s.Add(self.guide_mark,0,wx.EXPAND|wx.LEFT|wx.RIGHT|wx.BOTTOM,20)
        row=p.row(660)
        self.guide_back=button(p,'Previous',lambda e:self.guide_go(self.guide_index-1)); row.Add(self.guide_back,0,wx.RIGHT,8)
        self.guide_open=button(p,'Open workspace',self.guide_open_workspace,True); row.Add(self.guide_open,1,wx.RIGHT,8)
        self.guide_next=button(p,'Next',lambda e:self.guide_go(self.guide_index+1)); row.Add(self.guide_next,0,wx.RIGHT,8)
        row.Add(button(p,'Reset progress',self.guide_reset),0); s.Add(row,0,wx.EXPAND|wx.LEFT|wx.RIGHT|wx.BOTTOM,20)
        note=p.flow_label(p,'Progress is self-reported, saved locally, and does not certify a test or trigger any collection. Return using Guide in the header.'); s.Add(note,0,wx.EXPAND|wx.LEFT|wx.RIGHT|wx.BOTTOM,20)
        s.Add(button(p,'Open offline mock test',self.open_mock),0,wx.ALIGN_RIGHT|wx.LEFT|wx.RIGHT|wx.BOTTOM,20)
        self.guide_render()

    def guide_render(self):
        title,target,intro,body=GUIDE_STEPS[self.guide_index]
        n=len(GUIDE_STEPS); completed=len(self.guide_completed)
        self.guide_count.SetLabel(f'Step {self.guide_index+1} of {n}  |  {completed} of {n} completed')
        self.guide_gauge.SetValue(completed); self.guide_choice.SetSelection(self.guide_index)
        self.guide_title.SetLabel(title); self.guide_intro.SetLabel(intro); self.guide_text.SetValue(body); self.guide_text.SetInsertionPoint(0)
        self.guide_mark.SetValue(self.guide_index in self.guide_completed)
        self.guide_back.Enable(self.guide_index>0); self.guide_next.Enable(self.guide_index<n-1)
        self.guide_open.SetLabel('Open '+target); self.guide_open.Refresh()
        self.request_reflow()

    def guide_save(self):
        try:
            GUIDE_PROGRESS.parent.mkdir(parents=True,exist_ok=True)
            write_json(GUIDE_PROGRESS,{'step':self.guide_index,'completed':sorted(self.guide_completed)})
        except OSError:
            self.message('Walkthrough progress could not be saved locally. You can continue in this session.',True)

    def guide_go(self,index):
        if 0<=index<len(GUIDE_STEPS):
            self.guide_index=index; self.guide_render(); self.guide_save()

    def guide_toggle(self,event):
        if self.guide_mark.GetValue(): self.guide_completed.add(self.guide_index)
        else: self.guide_completed.discard(self.guide_index)
        self.guide_render(); self.guide_save()

    def guide_open_workspace(self,event):
        self.guide_save(); self.navigate(GUIDE_STEPS[self.guide_index][1])

    def guide_reset(self,event):
        if wx.MessageBox('Reset only walkthrough progress? Your evidence, cases and baseline will not change.','Reset walkthrough',wx.YES_NO|wx.NO_DEFAULT,self)==wx.YES:
            self.guide_completed.clear(); self.guide_go(0)

    def open_siem(self):
        path=ROOT/'reports/guardian_events.jsonl'
        if path.exists(): os.startfile(path)
        else: self.message('No SIEM log yet. Enable JSONL and collect first.')

    def open_baseline(self,event):
        p=ROOT/'data/live_baseline.csv'; p.parent.mkdir(exist_ok=True)
        if not p.exists(): p.write_text('ip,mac,hostname,owner\n',encoding='utf-8')
        os.startfile(p)

    def message(self,msg,error=False):
        wx.MessageBox(str(msg),'Network Guardian',wx.OK|(wx.ICON_ERROR if error else wx.ICON_INFORMATION),self)

    def set_busy(self,value):
        self.busy=value
        for w in (self.adapter,self.refresh,self.passive_btn,self.active_btn,self.compare,self.scope,self.scope_btn,self.services,self.feed_btn,self.siem,self.interval): w.Enable(not value and self.monitor_args is None)
        self.monitor_btn.Enable(not value or self.monitor_args is not None)
        self.head_status.SetLabel('COLLECTING LIVE EVIDENCE' if value else 'LIVE WORKSPACE  •  READY'); self.request_reflow()

    def work(self,fn,done,caption):
        if self.busy: return
        self.set_busy(True); self.SetStatusText(caption)
        def worker():
            try: result=fn(); error=None
            except Exception as ex: result=None; error=str(ex)
            wx.CallAfter(self.finished,result,error,done)
        threading.Thread(target=worker,daemon=True).start()

    def finished(self,result,error,done):
        if self.closing: return
        self.set_busy(False)
        if error:
            self.SetStatusText('Operation failed; previous displayed evidence is historical, not fresh.')
            self.head_status.SetLabel('FAILED  •  NO NEW VALIDATED EVIDENCE')
            if self.monitor_args: self.stop_monitor(); self.message('Monitoring stopped: '+error,True)
            else: self.message(error,True)
        else:
            try: done(result)
            except Exception as ex: self.message(str(ex),True); self.SetStatusText('Could not display result. Review private files locally.')

    def refresh_adapters(self,event):
        def done(rows):
            self.adapters=rows; self.adapter.Clear()
            for r in rows: self.adapter.Append(f"{r['Name']}  •  {r['InterfaceIndex']}  •  {r['Status']}")
            if rows:self.adapter.SetSelection(0)
            exe=find_nmap(); self.SetStatusText('Nmap found.' if exe else 'Nmap not found. Passive monitoring available; install Nmap for active discovery and vendor lookup.')
        self.work(get_adapters,done,'Reading Windows adapters…')

    def selected_index(self):
        i=self.adapter.GetSelection()
        if i==wx.NOT_FOUND or self.adapters[i]['Status']!='Up': raise ValueError('Select an active, authorised adapter.')
        return int(self.adapters[i]['InterfaceIndex'])

    def options(self):
        return (self.selected_index(),self.compare.GetValue(),None,False,None,self.siem.GetValue())

    def passive(self,event):
        try: args=self.options()
        except ValueError as ex: self.message(ex,True); return
        self.run_collection(args)

    def suggest_scope(self,event):
        try: index=self.selected_index()
        except ValueError as ex: self.message(ex,True); return
        def done(info):
            for address in info['ips']:
                interface=ipaddress.IPv4Interface(address)
                candidate=interface.network if interface.network.prefixlen>=24 else ipaddress.IPv4Network(f'{interface.ip}/24',strict=False)
                try: validate_scope(str(candidate),info['ips'])
                except ValueError: continue
                self.scope.SetValue(str(candidate)); self.SetStatusText('Suggested connected scope only; verify permission before discovery.'); return
            self.message('No eligible connected private IPv4 scope found.',True)
        self.work(lambda:adapter_info(index),done,'Reading local IPv4 scope…')

    def active(self,event):
        try: index,compare,_,_,_,siem=self.options(); scope=self.scope.GetValue().strip()
        except ValueError as ex: self.message(ex,True); return
        if not scope: self.message('Enter the exact private CIDR you are authorised to assess.',True); return
        if not find_nmap(): self.message('Nmap not found. Install Nmap and Npcap first.',True); return
        scan=self.services.GetValue(); dlg=wx.MessageDialog(self,f'Authorise active network traffic to {scope}?\n\nOnly proceed if you own or have explicit permission to assess this entire scope. Discovery sends probes; service detection connects to selected TCP ports. No exploit scripts are used.','Confirm authorised assessment',wx.YES_NO|wx.NO_DEFAULT|wx.ICON_WARNING)
        ok=dlg.ShowModal()==wx.ID_YES; dlg.Destroy()
        if ok: self.run_collection((index,compare,scope,scan,self.feed,siem))

    def choose_feed(self,event):
        with wx.FileDialog(self,'Select local NVD CVE JSON 2.0 feed',wildcard='JSON / gzip (*.json;*.gz)|*.json;*.gz',style=wx.FD_OPEN|wx.FD_FILE_MUST_EXIST) as dlg:
            if dlg.ShowModal()==wx.ID_OK:
                self.feed=Path(dlg.GetPath()); self.feed_label.SetLabel('NVD feed: '+self.feed.name); self.request_reflow()

    def run_collection(self,args):
        network=self.monitor_network if self.monitor_args else None
        def perform():
            if network is not None and adapter_info(args[0])!=network:
                raise RuntimeError('Adapter IPv4 configuration or gateway changed. Confirm authorisation before restarting monitoring.')
            return collect(*args)
        self.work(perform,lambda result:self.display(*result),'Collecting live evidence… Active scans may take several minutes; no overlapping runs.')

    def toggle_monitor(self,event):
        if self.monitor_args: self.stop_monitor(); return
        try: args=self.options()
        except ValueError as ex: self.message(ex,True); return
        if wx.MessageBox('Start periodic passive neighbour-table monitoring of the selected authorised network? Repeated observations are saved privately. Monitoring runs only while this window is open.','Confirm monitoring',wx.YES_NO|wx.NO_DEFAULT,self)!=wx.YES: return
        interval=self.interval.GetValue()*60000
        def done(info):
            self.monitor_args=args; self.monitor_network=info; self.monitor_btn.SetLabel('Stop monitoring'); self.timer.Start(interval); self.set_busy(False); self.run_collection(args)
        self.work(lambda:adapter_info(args[0]),done,'Checking selected monitoring network…')

    def stop_monitor(self):
        self.timer.Stop(); self.monitor_args=None; self.monitor_btn.SetLabel('Start monitoring'); self.set_busy(self.busy); self.SetStatusText('Monitoring stopped. Any current collection will finish.')

    def monitor_tick(self,event):
        if self.monitor_args and not self.busy: self.run_collection(self.monitor_args)

    def case_path(self): return self.path.with_name(self.path.stem+'_cases.json')
    def asset_path(self): return self.path.with_name(self.path.stem+'_asset_context.json')

    def display(self,snapshot,path):
        self.snapshot=snapshot; self.path=path; self.cases={}; self.notes={}
        if self.case_path().exists(): self.cases=json.loads(self.case_path().read_text(encoding='utf-8'))
        if self.asset_path().exists(): self.notes=json.loads(self.asset_path().read_text(encoding='utf-8'))
        summary=snapshot['summary']; ctx=snapshot['context']
        for key,v in [('approved',summary.get('approved_assets')),('observed',summary.get('observed_assets')),('active',len(snapshot.get('active_hosts',[])) if snapshot.get('scope') else None),('alerts',summary.get('alerts_generated')),('findings',len(snapshot.get('findings',[])) if snapshot.get('service_assessed') else None)]: self.metrics[key].SetLabel(fmt(v))
        counts={k:sum(a['severity']==k for a in snapshot['alerts']) for k in COLORS}
        evaluated=summary.get('alerts_generated') is not None
        self.severity_caption.SetLabel('Asset alerts in selected evidence' if evaluated else 'Baseline comparison not evaluated')
        for k,(bar,n) in self.bars.items():
            bar.SetValue(round(100*counts[k]/max(1,sum(counts.values()))) if evaluated else 0); n.SetLabel(str(counts[k]) if evaluated else '—')
        self.overview.SetValue('\n'.join([f"Captured UTC: {ctx.get('captured_at')}",f"Adapter: {ctx.get('interface_name')} / {ctx.get('link_speed')}",f"Local IPv4: {fmt(ctx.get('local_ipv4'))}",f"Gateway: {fmt(ctx.get('gateways'))}",f"DNS: {fmt(ctx.get('dns_servers'))}",f"Scope: {snapshot.get('scope') or 'Passive only'}",f"Visibility: Partial; cached entries can be stale, no missing-device conclusions.",f"{snapshot.get('scan_note','Historical collection')}",f"Vendor data: {snapshot.get('vendor_database','Unavailable')}",f"Assessment: {snapshot.get('assessment',{})}",f"Asset alert breakdown: {', '.join(k+' '+str(v) for k,v in counts.items() if v) or 'No alerts / not evaluated'}",f"Service observations: {len(snapshot.get('services',[]))}",f"SIEM: {snapshot.get('siem_status','Not enabled')}",f"Evidence: {path.name}",f"SHA-256: {digest(path)}"]))
        self.assets.display(snapshot['assets']); self.baseline.display(snapshot['baseline']); self.render_alerts(); self.service_table.display(snapshot.get('services',[])); self.findings.display(snapshot.get('findings',[])); self.topology.snapshot=snapshot; self.topology.Refresh(); self.refresh_archive(); self.asset_detail.SetValue('Select an asset.'); self.finding_detail.SetValue('Select a finding.'); self.SetStatusText('Evidence loaded: '+path.name+' • private identifiers visible')
        self.head_status.SetLabel('EVIDENCE  •  '+str(ctx.get('captured_at',''))[:19]+' UTC'); self.request_reflow()
        if self.book.GetSelection()==self.pages['Collection']: self.navigate('Overview')

    def render_alerts(self):
        records=[]
        for i,a in enumerate(self.snapshot['alerts']):
            c=self.cases.get(str(i),{}); records.append({**a,'_id':str(i),'case_status':c.get('status',a['status']),'analyst':c.get('analyst','')})
        priority={k:i for i,k in enumerate(COLORS)}; records.sort(key=lambda a:priority.get(a['severity'],99)); self.alerts.display(records); self.alert_detail.SetValue('Select an alert.'); self.case_notes.SetValue(''); self.analyst.SetValue(''); self.case_status.SetSelection(0)

    def show_alert(self,event):
        a=self.alerts.selected()
        if not a:return
        c=self.cases.get(a['_id'],{}); self.alert_detail.SetValue(f"{a['timestamp']} | {a['event']} | {a['severity']}\n{a['description']}\n{a['ip']} / {a['mac']} | Owner: {a['owner']}\nVerify identity and authorisation against independent evidence; do not assume compromise. Saved updates: {len(c.get('history',[]))}")
        if self.mock:
            actions={'NEW_DEVICE':'Authorisation unresolved. Ask IT / asset owner for the approved change record; document if unavailable.', 'MISSING_DEVICE':'Ask IT / printer owner to verify availability. Absence in this snapshot is not proof of an outage.', 'IP_CHANGED':'Check DHCP lease history and confirm device identity with IT.'}
            self.alert_detail.AppendText('\nMock next action: '+actions.get(a['event'],'Review the unexpected result.'))
        self.case_status.SetStringSelection(c.get('status',a['status'])); self.analyst.SetValue(c.get('analyst','')); self.case_notes.SetValue(c.get('notes',''))

    def save_case(self,event):
        a=self.alerts.selected()
        if not a or not self.path: self.message('Select an alert first.'); return
        if self.busy: self.message('Finish the current collection before editing cases.'); return
        key=a['_id']; analyst=self.analyst.GetValue().strip(); note=self.case_notes.GetValue().strip(); status=self.case_status.GetStringSelection()
        if not analyst or not note: self.message('Enter analyst name and evidence / rationale.'); return
        update={'updated_at':utc_now(),'analyst':analyst,'notes':note,'status':status}; old=self.cases.get(key,{})
        self.cases[key]={**update,'history':[*old.get('history',[]),update]}; write_json(self.case_path(),self.cases); self.render_alerts(); self.SetStatusText('Mock case update saved for this session.' if self.mock else 'Case update saved separately from original evidence.')

    def show_asset(self,event):
        a=self.assets.selected()
        if not a:return
        key=a['mac'] or 'ip:'+a['ip']; self.asset_detail.SetValue('OBSERVED EVIDENCE\n'+'\n'.join(f'{k.replace("_"," ").title()}: {fmt(v)}' for k,v in a.items())+'\n\nANALYST CONTEXT\n'+'\n'.join(f'{k}: {fmt(v)}' for k,v in self.notes.get(key,{}).get('fields',{}).items()))

    def edit_asset(self,event):
        a=self.assets.selected()
        if not a or not self.path or self.busy: self.message('Select an asset after collection finishes.'); return
        key=a['mac'] or 'ip:'+a['ip']; old=self.notes.get(key,{}).get('fields',{})
        dlg=wx.Dialog(self,title='Analyst-supplied asset context',style=wx.DEFAULT_DIALOG_STYLE|wx.RESIZE_BORDER); dlg.SetSize((min(self.FromDIP(610),self.GetSize().width),min(self.FromDIP(520),self.GetSize().height))); panel=color(wx.ScrolledWindow(dlg,style=wx.VSCROLL|wx.HSCROLL|wx.TAB_TRAVERSAL)); panel.SetScrollRate(12,12); panel.SetMinSize((1,1)); s=wx.BoxSizer(wx.VERTICAL); panel.SetSizer(s); inputs={}
        for field in ASSET_FIELDS:
            row=wx.BoxSizer(wx.VERTICAL); row.Add(label(panel,field),0,wx.BOTTOM,4); w=text_box(panel,old.get(field,'')); inputs[field]=w; row.Add(w,0,wx.EXPAND); s.Add(row,0,wx.EXPAND|wx.ALL,8)
        outer=wx.BoxSizer(wx.VERTICAL); outer.Add(panel,1,wx.EXPAND); outer.Add(dlg.CreateButtonSizer(wx.OK|wx.CANCEL),0,wx.ALIGN_RIGHT|wx.ALL,10); dlg.SetSizer(outer); dlg.Layout(); panel.FitInside()
        if dlg.ShowModal()==wx.ID_OK:
            self.notes[key]={'updated_at':utc_now(),'fields':{k:v.GetValue() for k,v in inputs.items()}}; write_json(self.asset_path(),self.notes); self.show_asset(None)
        dlg.Destroy()

    def refresh_archive(self):
        from datetime import datetime,timezone
        rows=[{'file':p.name,'modified':datetime.fromtimestamp(p.stat().st_mtime,timezone.utc).isoformat(),'size':p.stat().st_size} for p in sorted((ROOT/'reports').glob('live_*_evidence.json'),reverse=True)]; self.archive.display(rows)

    def load_archive(self,event):
        if self.busy or self.monitor_args: self.message('Stop monitoring and finish current collection before loading historical evidence.'); return
        row=self.archive.selected()
        if not row: self.message('Select an evidence snapshot.'); return
        path=ROOT/'reports'/row['file']
        try:
            sidecar=path.with_suffix('.sha256')
            if sidecar.exists() and sidecar.read_text(encoding='ascii').strip()!=digest(path):
                raise ValueError('Evidence SHA-256 mismatch; file may have changed.')
            self.display(json.loads(path.read_text(encoding='utf-8')),path); self.SetStatusText('Historical evidence loaded. '+('Local hash matched.' if sidecar.exists() else 'Legacy evidence: no stored hash.')); self.head_status.SetLabel('HISTORICAL EVIDENCE'); self.request_reflow()
        except (ValueError,OSError,KeyError) as ex: self.message(ex,True)

    def export_csv(self,event):
        if not self.snapshot or not self.path: self.message('Collect or load evidence first.'); return
        dest=self.path.with_name(self.path.stem+'_alerts_export.csv'); fields=['timestamp','event','severity','ip','mac','hostname','owner','description','status','case_status','analyst','notes']
        with dest.open('w',newline='',encoding='utf-8') as f:
            writer=csv.DictWriter(f,fieldnames=fields); writer.writeheader()
            for i,a in enumerate(self.snapshot['alerts']):
                c=self.cases.get(str(i),{}); row={**a,'case_status':c.get('status',a['status']),'analyst':c.get('analyst',''),'notes':c.get('notes','')}; writer.writerow({k:safe_csv_value(row.get(k,'')) for k in fields})
        self.message('Private export saved: '+dest.name)

    def on_close(self,event):
        if self.busy:
            self.message('A collection is running. Close after it completes; this prevents interrupted evidence writes.'); event.Veto(); return
        self.closing=True; self.timer.Stop()
        if self.mock_temp is not None: self.mock_temp.cleanup()
        if self._layout_timer is not None: self._layout_timer.Stop()
        event.Skip()


if __name__=='__main__':
    app=wx.App(False); frame=Frame(mock="--mock" in sys.argv); frame.Show(); app.MainLoop()
