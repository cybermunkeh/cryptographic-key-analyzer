import json
import socket
import sys

import numpy as np
import pytest
from PySide6 import QtCore, QtWidgets as W
from PySide6.QtTest import QTest
from analyzer.ui import Window
from analyzer.core import reference


@pytest.fixture(scope='module')
def app():
    return W.QApplication.instance() or W.QApplication([])


@pytest.fixture
def window(app):
    errors=[]
    original=sys.excepthook
    sys.excepthook=lambda *args: errors.append(args)
    w=Window(); w.show(); app.processEvents()
    yield w
    w.close(); app.processEvents(); sys.excepthook=original
    assert not errors, [(x[0].__name__,str(x[1])) for x in errors]


def test_mask_toggle_and_charts(window,app):
    w=window
    w.add_record(reference('Counter (TEST)',256))
    root=w.structure.topLevelItem(0)
    last=root.childCount()-1
    assert 'MASKED' in root.child(root.childCount()-1).text(1)
    QTest.mouseClick(w.reveal,QtCore.Qt.LeftButton)
    app.processEvents()
    assert w.reveal.isChecked()
    assert len(w.binary.ci.items)==2
    assert len(w.statplots.ci.items)==4
    assert len(w.corrplots.ci.items)==3
    for tab in range(w.tabs.count()):
        w.tabs.setCurrentIndex(tab); app.processEvents()
    w.width.setValue(64); app.processEvents()
    assert 'MASKED' not in w.structure.topLevelItem(0).child(last).text(1)
    w.reveal.setChecked(False)
    assert 'MASKED' in w.structure.topLevelItem(0).child(last).text(1)
    assert len(w.binary.ci.items)==1


def test_multi_selection_remove_clear(window,app):
    w=window
    for kind in ['Counter (TEST)','Pattern (TEST)','OS CSPRNG']:
        w.add_record(reference(kind,32))
    w.items.selectAll(); w.reveal.setChecked(True); w.stack.setChecked(True); app.processEvents()
    assert len(w.selected())==3
    assert len(w.binary.ci.items)==4
    assert len(w.corrplots.ci.items)==4
    w.items.item(1).setSelected(False)
    keep=w.records[1]
    w.remove(); app.processEvents()
    assert w.records==[keep]
    buf=keep.data; w.clear(); assert not any(buf) and not w.records


def test_file_directory_import_and_export(window,app,material,tmp_path,monkeypatch):
    w=window
    sub=tmp_path/'nested'; sub.mkdir()
    for name in ['rsa-pkcs8.pem','certificate.der','material.hex']:
        (sub/name).write_bytes(material[name][0])
    (sub/'empty').touch()
    # Any runtime connection would fail this workflow.
    monkeypatch.setattr(socket.socket,'connect',lambda *a,**k: pytest.fail('Network use'))
    monkeypatch.setattr(socket.socket,'sendto',lambda *a,**k: pytest.fail('Network use'))
    monkeypatch.setattr(socket,'getaddrinfo',lambda *a,**k: pytest.fail('Network use'))
    w.load_paths([str(tmp_path)])
    assert len(w.records)==3
    assert 'Import failed' in w.log.toPlainText()
    report=tmp_path/'report.json'
    monkeypatch.setattr(W.QFileDialog,'getSaveFileName',lambda *a,**k:(str(report),''))
    w.export()
    out=json.loads(report.read_text())
    assert len(out['records'])==3
    assert not any('parameters' in r for r in out['records'])
    for name in ['rsa-pkcs8.pem','certificate.der','material.hex']:
        assert (sub/name).read_bytes()==material[name][0]


def test_fullscreen_plot_and_tab(window,app):
    import pyqtgraph as pg
    w=window; w.add_record(reference('Counter (TEST)',128)); w.reveal.setChecked(True)
    closer=QtCore.QTimer()
    closer.timeout.connect(lambda:[d.reject() for d in app.topLevelWidgets() if isinstance(d,W.QDialog) and d.isVisible()])
    closer.start(50)
    try:
        for canvas in (w.binary,w.statplots,w.corrplots):
            for plot in list(canvas.ci.items):
                if not isinstance(plot,pg.PlotItem): continue
                w.enlarge_plot(plot)
        w.tabs.setCurrentWidget(w.binary)
        w.fullscreen_plot(None)
    finally: closer.stop()
    assert w.tabs.currentWidget() is w.binary and w.tabs.count()==7


def test_mask_after_switch_and_drop(window,app,material,tmp_path):
    w=window
    f=tmp_path/'key.pem'; f.write_bytes(material['rsa-pkcs8.pem'][0])
    mime=QtCore.QMimeData(); mime.setUrls([QtCore.QUrl.fromLocalFile(str(f))])
    from PySide6 import QtGui
    drag=QtGui.QDragEnterEvent(QtCore.QPoint(100,100),QtCore.Qt.CopyAction,mime,QtCore.Qt.LeftButton,QtCore.Qt.NoModifier)
    w.dragEnterEvent(drag); assert drag.isAccepted()
    drop=QtGui.QDropEvent(QtCore.QPointF(100,100),QtCore.Qt.CopyAction,mime,QtCore.Qt.LeftButton,QtCore.Qt.NoModifier)
    w.dropEvent(drop)
    assert len(w.records)==1
    w.reveal.setChecked(True); w.source.setCurrentText('p')
    assert 'Source: p' in w.overview.toPlainText()
    w.reveal.setChecked(False)
    root=w.structure.topLevelItem(0)
    assert all('MASKED' in root.child(i).text(1) for i in range(len(w.records[0].properties),root.childCount()))


def test_password_dialog_import(window,material,tmp_path,monkeypatch):
    f=tmp_path/'encrypted'; f.write_bytes(material['encrypted.pem'][0])
    monkeypatch.setattr(W.QInputDialog,'getText',lambda *a,**k:('test-only',True))
    window.load_paths([str(f)])
    assert len(window.records)==1
    assert 'test-only' not in window.log.toPlainText()


def test_reference_approval_in_ui(window,material,tmp_path,monkeypatch):
    config=tmp_path/'vpn.ovpn'; config.write_text('client\nkey key.pem\n')
    (tmp_path/'key.pem').write_bytes(material['rsa-pkcs8.pem'][0])
    window.load_paths([str(config)])
    assert len(window.records)==1 and window.records[0].references
    monkeypatch.setattr(W.QMessageBox,'question',lambda *a,**kw:W.QMessageBox.No)
    window.resolve_selected(); assert len(window.records)==1
    monkeypatch.setattr(W.QMessageBox,'question',lambda *a,**kw:W.QMessageBox.Yes)
    window.resolve_selected()
    assert len(window.records)==2 and window.records[-1].properties['algorithm']=='RSA'


def test_encrypted_canceled_is_marked(window,material,tmp_path,monkeypatch):
    path=tmp_path/'encrypted'; path.write_bytes(material['encrypted.pem'][0])
    monkeypatch.setattr(W.QInputDialog,'getText',lambda *a,**kw:('',False))
    window.load_paths([str(path)])
    assert len(window.records)==1
    assert window.records[0].properties['status']=='encrypted' and not window.records[0].data
