import sys, json, os
from pathlib import Path
import numpy as np
import pyqtgraph as pg
from PySide6 import QtCore, QtGui, QtWidgets as W
from .core import Record, import_data, PasswordRequired, UnsupportedFormat, statistics, audit, reference
from .references import local_path,resolve_references

MAX_RECORDS=512
MAX_TOTAL_BYTES=64*1024*1024

class Window(W.QMainWindow):
    def __init__(self):
        super().__init__(); self.records=[]; self.setWindowTitle('Cryptographic Key Analyzer • Offline'); self.resize(1400,850); self.setAcceptDrops(True)
        self.setStyleSheet('QWidget { background:#151b26; color:#dce5f2; font-size:12px; } QTreeWidget,QListWidget,QPlainTextEdit { background:#101620; border:1px solid #303c50; } QPushButton,QComboBox,QSpinBox,QDoubleSpinBox { background:#25344a; padding:6px; border:1px solid #3d526e; border-radius:3px; } QTabBar::tab { padding:9px; } QTabBar::tab:selected { background:#304867; } QHeaderView::section { background:#26364b; padding:5px; }')
        toolbar=self.addToolBar('Actions'); toolbar.setMovable(False)
        for title,fn in [('Import files',self.pick_files),('Import directory',self.pick_dir),('Resolve references',self.resolve_selected),('Reference generator',self.generate),('Export report',self.export),('Remove selected',self.remove),('Clear memory',self.clear)]:
            action=toolbar.addAction(title); action.triggered.connect(fn)
        self.reveal=W.QCheckBox('Activate sensitive visualizations'); self.reveal.toggled.connect(self.refresh); toolbar.addWidget(self.reveal)
        dark=toolbar.addAction('Toggle theme'); dark.triggered.connect(self.theme)
        self.split=W.QSplitter(); self.setCentralWidget(self.split)
        self.items=W.QListWidget(); self.items.setSelectionMode(W.QAbstractItemView.ExtendedSelection); self.items.itemSelectionChanged.connect(self.refresh); self.split.addWidget(self.items)
        center=W.QWidget(); layout=W.QVBoxLayout(center); self.split.addWidget(center)
        controls=W.QHBoxLayout(); layout.addLayout(controls)
        controls.addWidget(W.QLabel('Source:')); self.source=W.QComboBox(); self.source.addItem('Serialized material'); self.source.currentIndexChanged.connect(self.refresh); controls.addWidget(self.source)
        controls.addWidget(W.QLabel('Matrix width:')); self.width=W.QSpinBox(); self.width.setRange(8,2048); self.width.setValue(64); self.width.valueChanged.connect(self.refresh); controls.addWidget(self.width)
        self.stack=W.QCheckBox('Stack selected'); self.stack.toggled.connect(self.refresh); controls.addWidget(self.stack)
        self.raw=W.QCheckBox('Import as raw'); self.raw.setToolTip('Explicit override for ambiguous HEX, Base64 or ASN.1-looking raw data'); controls.addWidget(self.raw)
        self.tabs=W.QTabWidget(); self.tabs.setUsesScrollButtons(True); layout.addWidget(self.tabs)
        self.overview=W.QPlainTextEdit(); self.overview.setReadOnly(True); self.tabs.addTab(self.overview,'Overview')
        self.binary=pg.GraphicsLayoutWidget(); self.tabs.addTab(self.binary,'Binary Visualization')
        self.statplots=pg.GraphicsLayoutWidget(); self.tabs.addTab(self.statplots,'Statistics')
        self.corrplots=pg.GraphicsLayoutWidget(); self.tabs.addTab(self.corrplots,'Correlation')
        self.validation=W.QPlainTextEdit(); self.validation.setReadOnly(True); self.tabs.addTab(self.validation,'Cryptographic Validation')
        self.structure=W.QTreeWidget(); self.structure.setHeaderLabels(['Parameter','Value / encoding']); self.tabs.addTab(self.structure,'Key Structure')
        self.batch=W.QTreeWidget(); self.batch.setHeaderLabels(['Severity','Object','Finding']); self.tabs.addTab(self.batch,'Batch Audit')
        self.props=W.QPlainTextEdit(); self.props.setReadOnly(True); self.split.addWidget(self.props); self.split.setSizes([240,950,310])
        self.log=W.QPlainTextEdit(); self.log.setReadOnly(True); self.log.setMaximumBlockCount(300)
        dock=W.QDockWidget('Analysis log — no key parameters',self); dock.setWidget(self.log); self.addDockWidget(QtCore.Qt.BottomDockWidgetArea,dock); dock.setMaximumHeight(150)
        self.statusBar().showMessage('Offline • No files loaded • Sensitive views masked')
        self.tabs.setContextMenuPolicy(QtCore.Qt.CustomContextMenu); self.tabs.customContextMenuRequested.connect(self.fullscreen_plot)
        self.fullscreen_action=QtGui.QAction('Fullscreen chart',self); self.fullscreen_action.setShortcut('F11'); self.fullscreen_action.triggered.connect(lambda:self.fullscreen_plot(None)); self.addAction(self.fullscreen_action)
        self.refresh()
    def theme(self):
        self.setStyleSheet('' if self.styleSheet() else 'QWidget { background:#151b26; color:#dce5f2; } QPlainTextEdit,QListWidget,QTreeWidget { background:#101620; }')
    def selected(self): return [self.records[self.items.row(i)] for i in self.items.selectedItems()]
    def pick_files(self):
        files,_=W.QFileDialog.getOpenFileNames(self,'Import keys and certificates'); self.load_paths(files)
    def pick_dir(self):
        folder=W.QFileDialog.getExistingDirectory(self,'Recursive import')
        if folder: self.load_paths([folder])
    def dragEnterEvent(self,e):
        if e.mimeData().hasUrls(): e.acceptProposedAction()
    def dropEvent(self,e): self.load_paths([u.toLocalFile() for u in e.mimeData().urls() if u.isLocalFile()])
    def load_paths(self,paths):
        files=[]
        for p in paths:
            try:
                path=local_path(p)
                if path.is_symlink() or path.is_junction(): continue
                if path.is_dir():
                    for folder,dirs,names in os.walk(path,followlinks=False):
                        dirs[:]=[d for d in dirs if not (Path(folder)/d).is_symlink() and not (Path(folder)/d).is_junction()]
                        for name in names:
                            f=Path(folder)/name
                            if not f.is_symlink() and not f.is_junction(): files.append(f)
                            if len(files)>=MAX_RECORDS: break
                        if len(files)>=MAX_RECORDS: break
                else: files.append(path)
            except OSError:
                self.log.appendPlainText('Unable to enumerate local path')
            except ValueError:
                self.log.appendPlainText('Network paths are disabled for offline analysis')
            if len(files)>=MAX_RECORDS:
                self.log.appendPlainText('Import limited to 512 files per operation'); break
        progress=W.QProgressDialog('Importing locally…','Cancel',0,len(files),self); progress.setWindowModality(QtCore.Qt.WindowModal)
        for idx,path in enumerate(files):
            progress.setValue(idx); W.QApplication.processEvents()
            if progress.wasCanceled(): break
            try:
                if path.stat().st_size>16*1024*1024: raise ValueError('File exceeds 16 MiB limit')
                data=path.read_bytes()
                if len(self.records)>=MAX_RECORDS or sum(len(r.data)+sum(len(v) for v in r.parameters.values()) for r in self.records)+2*len(data)>MAX_TOTAL_BYTES:
                    self.log.appendPlainText('Session limit reached: 512 objects / 64 MiB retained material'); break
                try: result=import_data(data,path.name,force_raw=self.raw.isChecked())
                except PasswordRequired:
                    pw,ok=W.QInputDialog.getText(self,'Encrypted container',f'Password for {path.name}',W.QLineEdit.Password)
                    if not ok:
                        self.add_record(Record(path.name,'Encrypted object',bytearray(),{'role':'other_secret','status':'encrypted'},findings=[('INCONCLUSIVE','Password entry canceled; no decrypted material extracted')]))
                        continue
                    try: result=import_data(data,path.name,pw,force_raw=self.raw.isChecked())
                    finally: pw=None
                for r in result:
                    r.source_path=str(path)
                    if os.name=='nt': r.findings.append(('INCONCLUSIVE','Windows ACL permissions not assessed'))
                    elif path.stat().st_mode & 0o077 and r.properties.get('private'): r.findings.append(('MEDIUM','Private key accessible to group or others'))
                    self.add_record(r)
                self.log.appendPlainText(f'Imported {path.name}: {len(result)} object(s)')
            except UnsupportedFormat as exc:
                self.log.appendPlainText(str(exc))
            except Exception as exc:
                # Parser exception strings may contain material. Log only class; display controlled generic error.
                self.log.appendPlainText(f'Import failed: {path.name} ({type(exc).__name__}); unsupported, malformed, or wrong password')
                if data:
                    self.add_record(Record(path.name,'Import status',bytearray(),{'role':'other_secret','status':'invalid_or_unreadable'},findings=[('INCONCLUSIVE','Parsing or decryption failed; no validated material extracted')]))
            finally: data=None
        progress.setValue(len(files)); self.refresh()
    def add_record(self,r):
        self.records.append(r); self.items.addItem(f'{r.name}\n{r.format} • {r.properties.get("role", "other_secret")} • {r.properties.get("status", "parsed")}'); self.items.setCurrentRow(len(self.records)-1)
    def resolve_selected(self):
        selected=list(self.selected())
        if not any(r.references for r in selected):
            self.log.appendPlainText('No external file references in selected objects'); return
        def approve(path,purpose):
            return W.QMessageBox.question(self,'Resolve external file reference',f'Import this local file?\n\nPurpose: {purpose}\nPath: {path}\n\nOnly this file is approved. Further references require another approval.',W.QMessageBox.Yes|W.QMessageBox.No,W.QMessageBox.No)==W.QMessageBox.Yes
        outcomes=resolve_references(selected,approve,self.load_paths)
        self.log.appendPlainText('Reference resolution: '+', '.join(outcomes))
    def generate(self):
        dialog=W.QDialog(self); dialog.setWindowTitle('Reference data — insecure generators are TEST ONLY'); form=W.QFormLayout(dialog)
        kind=W.QComboBox(); kind.addItems(['OS CSPRNG','Mersenne Twister (TEST)','LFSR (TEST)','Counter (TEST)','Pattern (TEST)','Biased (TEST)','Small seed (TEST)'])
        size=W.QSpinBox(); size.setRange(1,1048576); size.setValue(256)
        seed=W.QSpinBox(); seed.setRange(0,2147483647); seed.setValue(1)
        bias=W.QDoubleSpinBox(); bias.setRange(0,1); bias.setSingleStep(.01); bias.setValue(.5)
        constant=W.QSpinBox(); constant.setRange(0,1048576)
        for label,widget in [('Generator',kind),('Bytes',size),('Seed',seed),('Probability of bit 1',bias),('Constant zero prefix bytes',constant)]: form.addRow(label,widget)
        buttons=W.QDialogButtonBox(W.QDialogButtonBox.Ok|W.QDialogButtonBox.Cancel); buttons.accepted.connect(dialog.accept); buttons.rejected.connect(dialog.reject); form.addRow(buttons)
        if dialog.exec():
            if constant.value()>size.value():
                W.QMessageBox.warning(self,'Invalid prefix','Constant prefix must not exceed the total byte count.'); return
            if len(self.records)>=MAX_RECORDS:
                W.QMessageBox.warning(self,'Session full','Remove records before generating more references.'); return
            self.add_record(reference(kind.currentText(),size.value(),seed.value(),bias.value(),constant.value()))
    def remove(self):
        self.items.blockSignals(True)
        for i in sorted([self.items.row(x) for x in self.items.selectedItems()],reverse=True):
            r=self.records.pop(i); r.wipe(); self.items.takeItem(i)
        self.items.blockSignals(False); self.refresh()
    def clear(self):
        self.items.clear()
        for r in self.records: r.wipe()
        self.records.clear(); self.refresh(); self.log.appendPlainText('Released records; mutable buffers overwritten. Python / OS copies cannot be guaranteed erased.')
    def closeEvent(self,event): self.clear(); event.accept()
    def export(self):
        path,_=W.QFileDialog.getSaveFileName(self,'Export non-sensitive report','','JSON (*.json)')
        if path:
            report={'warning':'Statistics do not establish key strength. No private parameters included. Names and certificate identities may be identifying.','records':[r.report() for r in self.records],'batch':audit(self.records)}
            try:
                local_path(path).write_text(json.dumps(report,indent=2,allow_nan=False),encoding='utf-8')
                self.log.appendPlainText('Non-sensitive analysis report exported explicitly')
            except (OSError,ValueError): W.QMessageBox.warning(self,'Export failed','Choose a writable local JSON destination.')
    def fullscreen_plot(self,pos):
        widget=self.tabs.currentWidget()
        if widget not in (self.binary,self.statplots,self.corrplots): return
        index=self.tabs.indexOf(widget); title=self.tabs.tabText(index); self.tabs.removeTab(index)
        dlg=W.QDialog(self); dlg.setWindowTitle(title+' — Esc to return'); lay=W.QVBoxLayout(dlg); lay.addWidget(widget); dlg.showFullScreen(); dlg.exec()
        widget.setParent(self.tabs); self.tabs.insertTab(index,widget,title); self.tabs.setCurrentIndex(index); dlg.deleteLater()
    def matrix(self,canvas,title,matrix,row=0,col=0,binary=False):
        plot=canvas.addPlot(row=row,col=col,title=title); plot.invertY(True); plot.setAspectLocked(True)
        im=pg.ImageItem(np.asarray(matrix,dtype=float),axisOrder='row-major'); plot.addItem(im)
        im.setLookupTable(np.array([[255,255,255,255],[0,0,0,255]],dtype=np.uint8) if binary else pg.colormap.get('viridis').getLookupTable())
        im.setLevels((0,1) if binary else (float(np.min(matrix)),max(float(np.max(matrix)),float(np.min(matrix))+1e-9)))
        self.add_plot_fullscreen(plot)
        return plot
    def add_plot_fullscreen(self,plot):
        action=QtGui.QAction('Fullscreen this diagram',plot.getViewBox().menu)
        action.triggered.connect(lambda:self.enlarge_plot(plot)); plot.getViewBox().menu.addAction(action)
    def enlarge_plot(self,plot):
        dialog=W.QDialog(self); dialog.setWindowTitle('Diagram — Esc to return'); layout=W.QVBoxLayout(dialog)
        canvas=pg.GraphicsLayoutWidget(); layout.addWidget(canvas); target=canvas.addPlot(title=plot.titleLabel.text)
        target.invertY(plot.getViewBox().state['yInverted']); target.setAspectLocked(plot.getViewBox().state['aspectLocked'])
        for item in plot.items:
            if isinstance(item,pg.ImageItem):
                clone=pg.ImageItem(item.image,axisOrder='row-major'); clone.setLookupTable(item.lut); clone.setLevels(item.levels); target.addItem(clone)
            elif isinstance(item,pg.PlotDataItem):
                x,y=item.getData()
                if x is not None: target.plot(x,y,pen=item.opts['pen'],symbol=item.opts['symbol'])
            elif isinstance(item,pg.BarGraphItem): target.addItem(pg.BarGraphItem(**item.opts))
            elif isinstance(item,pg.InfiniteLine): target.addLine(x=item.value() if item.angle==90 else None,y=item.value() if item.angle!=90 else None,pen=item.pen)
        dialog.showFullScreen(); dialog.exec(); canvas.clear(); dialog.deleteLater()
    def refresh(self,*args):
        selected=self.selected(); r=selected[0] if selected else None
        self.batch.clear()
        for finding in audit(self.records): W.QTreeWidgetItem(self.batch,list(finding))
        self.props.setPlainText(json.dumps(r.properties,indent=2) if r else 'Import files, drop a directory, or generate references.\n\nAll analysis is local.\nNo network functionality.')
        self.overview.setPlainText(('Selected: '+r.name+'\nFormat: '+r.format+'\n\n'+json.dumps(statistics(r.data),indent=2)+'\n\nStatistics of serialized keys include format headers. Select an individual parameter for material-specific visualization.\nNever infer cryptographic security from visual randomness.') if r else 'CRYPTOGRAPHIC KEY ANALYZER\n\nOffline key inspection and batch audit\n\nImport → select → inspect properties → explicitly activate sensitive visualizations.\n\nRight-click a chart tab to open it fullscreen.\nDrag plots to pan; use mouse wheel to zoom.')
        self.validation.setPlainText(json.dumps({'properties':r.properties,'findings':r.findings},indent=2) if r else 'No selection')
        current=self.source.currentText(); choices=['Serialized material']+(list(r.parameters) if r else [])
        if [self.source.itemText(i) for i in range(self.source.count())]!=choices:
            self.source.blockSignals(True); self.source.clear(); self.source.addItems(choices); self.source.setCurrentText(current if current in choices else choices[0]); self.source.blockSignals(False)
        self.structure.clear()
        if r:
            root=W.QTreeWidgetItem(self.structure,[r.format,r.name])
            for k,v in r.properties.items(): W.QTreeWidgetItem(root,[k,str(v)])
            for k,v in r.parameters.items(): W.QTreeWidgetItem(root,[k,(bytes(v[:4096]).hex()+(' … [display cap 4096 bytes]' if len(v)>4096 else '')) if self.reveal.isChecked() else f'[MASKED • {len(v)} bytes]'])
            for ref in r.references: W.QTreeWidgetItem(root,['Pending file reference',ref['purpose']+' → '+ref['path']])
            root.setExpanded(True)
        for canvas in (self.binary,self.statplots,self.corrplots): canvas.clear()
        self.statusBar().showMessage(f'{len(self.records)} objects • {len(selected)} selected • Offline • '+('Sensitive views active' if self.reveal.isChecked() else 'Sensitive views masked'))
        if not self.reveal.isChecked() or not r:
            for canvas in (self.binary,self.statplots,self.corrplots): canvas.addLabel('Sensitive visualization masked — activate explicitly in toolbar')
            return
        key=self.source.currentText(); data=r.parameters.get(key,r.data); a=np.frombuffer(data,dtype=np.uint8); bits=np.unpackbits(a); width=self.width.value()
        self.overview.setPlainText(f'Selected: {r.name}\nSource: {key}\nFormat: {r.format}\n\n'+json.dumps(statistics(data),indent=2)+'\n\nEntropy and visual patterns do not establish cryptographic strength. Statistical tests assume an IID source; structured key parameters may violate that assumption.')
        if not len(a):
            for canvas in (self.binary,self.statplots,self.corrplots): canvas.addLabel('No extracted material — inspect status and findings')
            return
        datasets=selected if self.stack.isChecked() else [r]
        # Cap rendering only; statistics use the complete selected material.
        for idx,record in enumerate(datasets[:32]):
            d=record.parameters.get(key,record.data); b=np.unpackbits(np.frombuffer(d,dtype=np.uint8))[:1048576]; pad=np.pad(b,(0,(-len(b))%width))
            if not len(b): continue
            self.matrix(self.binary,record.name+' — bit map (white padding; display cap 1 Mbit)',pad.reshape(-1,width),idx,0,True)
        aa=a[:1048576]; self.matrix(self.binary,'Byte heatmap',np.pad(aa,(0,(-len(aa))%64)).reshape(-1,64),0,1)
        hist=self.statplots.addPlot(row=0,col=0,title='Byte histogram — reference N/256'); hist.addItem(pg.BarGraphItem(x=np.arange(256),height=np.bincount(a,minlength=256),width=.9,brush='#61b7db')); hist.addLine(y=len(a)/256,pen='r')
        pos=self.statplots.addPlot(row=0,col=1,title='Bit balance by byte position (MSB first)'); pos.plot(np.arange(8),bits.reshape(-1,8).mean(axis=0),symbol='o'); pos.addLine(y=.5,pen='r'); pos.setYRange(0,1)
        signal=bits[:1048576].astype(float); signal-=signal.mean()
        fft=self.statplots.addPlot(row=1,col=0,title='FFT power — centered bit stream'); fft.plot(np.fft.rfftfreq(len(signal)),np.abs(np.fft.rfft(signal))**2/len(signal))
        auto=self.statplots.addPlot(row=1,col=1,title='Bit autocorrelation — normalized, first 256 lags')
        denom=float(signal@signal)
        ac=np.fft.irfft(np.abs(np.fft.rfft(signal,n=2*len(signal)))**2)[:min(256,len(signal))]; auto.plot(ac/denom if denom else np.zeros(len(ac)))
        chosen=selected[:64]; n=len(chosen); ham=np.zeros((n,n)); corr=np.zeros((n,n))
        for i,x in enumerate(chosen):
            for j,y in enumerate(chosen):
                xd=np.frombuffer(x.parameters.get(key,x.data),dtype=np.uint8); yd=np.frombuffer(y.parameters.get(key,y.data),dtype=np.uint8); length=min(len(xd),len(yd),131072)
                if length:
                    xb=np.unpackbits(xd[:length]); yb=np.unpackbits(yd[:length]); ham[i,j]=np.mean(xb!=yb)
                    corr[i,j]=np.corrcoef(xb,yb)[0,1] if xb.std() and yb.std() else 0
        hp=self.matrix(self.corrplots,'Hamming fraction — common prefix, cap 1 Mbit',ham,0,0)
        cp=self.matrix(self.corrplots,'Bit Pearson — constant streams: 0 (undefined)',corr,0,1)
        hp.items[0].setLevels((0,1)); cp.items[0].setLevels((-1,1))
        labels=[(i,x.name[:20]) for i,x in enumerate(chosen)]
        for plot in (hp,cp):
            plot.getAxis('left').setTicks([labels]); plot.getAxis('bottom').setTicks([[(i,str(i+1)) for i in range(n)]])
        rows=[np.unpackbits(np.frombuffer(x.parameters.get(key,x.data),dtype=np.uint8)) for x in chosen]
        length=min(map(len,rows),default=0)
        if n>1 and length:
            mat=np.array([v[:min(length,8192)] for v in rows]); constants=np.all(mat==mat[0],axis=0).astype(float)
            p=self.corrplots.addPlot(row=1,col=0,title='Constant bit positions across selected samples (1=constant)'); p.plot(constants)
        windows=[bytes(a[i:i+4]) for i in range(max(0,min(len(a),131072)-3))]
        from collections import Counter
        repeated=Counter(windows); freq=sorted([v for v in repeated.values() if v>1],reverse=True)[:128]
        p=self.corrplots.addPlot(row=1,col=1,title='Repeated overlapping 4-byte windows — counts, not strength'); p.plot(freq,symbol='o')
        for canvas in (self.statplots,self.corrplots):
            for item in canvas.ci.items:
                if isinstance(item,pg.PlotItem) and not any(a.text()=='Fullscreen this diagram' for a in item.getViewBox().menu.actions()): self.add_plot_fullscreen(item)
        self.statusBar().showMessage(f'{len(self.records)} objects • {len(selected)} selected • {len(data)} bytes in active source • Offline')

def main():
    app=W.QApplication(sys.argv); app.setApplicationName('Cryptographic Key Analyzer'); pg.setConfigOptions(antialias=True,background='#101620',foreground='#c7d5e7')
    window=Window(); window.show()
    if len(sys.argv)>1: window.load_paths(sys.argv[1:])
    sys.exit(app.exec())
