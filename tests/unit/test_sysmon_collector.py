from pathlib import Path

from agent.windows.sysmon_collector import SysmonCollector

XML = (Path(__file__).resolve().parents[1] / "fixtures/sysmon_process.xml").read_text()


class FakeEvtLog:
    """Imita o win32evtlog do pywin32 para testar o coletor fora do Windows."""

    EvtQueryChannelPath = 1
    EvtQueryForwardDirection = 0x100
    EvtRenderEventXml = 1

    def __init__(self, xmls):
        self.xmls = list(xmls)
        self.queries = []

    def EvtQuery(self, channel, flags, xpath):  # noqa: N802 (nome da API do pywin32)
        self.queries.append(xpath)
        return iter([self.xmls])

    def EvtNext(self, handle, count):  # noqa: N802
        return next(handle, [])

    def EvtRender(self, h, flags):  # noqa: N802
        return h


def test_collector_reads_and_persists_bookmark(tmp_path):
    state = tmp_path / "sysmon.state"
    fake = FakeEvtLog([XML, XML.replace("4242", "4243")])
    col = SysmonCollector(str(state), evtlog=fake)
    events = col.collect("ag-w")
    assert len(events) == 2 and events[0]["process"] == "powershell.exe"
    assert state.read_text() == "4243"
    again = SysmonCollector(str(state), evtlog=FakeEvtLog([]))
    again.collect("ag-w")
    assert again.evt.queries == ["*[System[EventRecordID > 4243]]"]
