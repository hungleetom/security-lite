"""보안관제Lite 간단 버전: python main.py"""
import argparse
import json
from pathlib import Path
import queue
import threading
from contextlib import ExitStack
from time import monotonic
import tkinter as tk
from tkinter import ttk
from http_traffic import HttpPatterns, HttpReceiver
from monitor import snapshot, rates


def make_table(parent, columns):
    table = ttk.Frame(parent)
    table.grid(row=0, column=0, sticky='nsew')
    parent.rowconfigure(0, weight=1)
    parent.columnconfigure(0, weight=1)
    table.rowconfigure(0, weight=1)
    table.columnconfigure(0, weight=1)
    keys = [key for key, _, _ in columns]
    tree = ttk.Treeview(table, columns=keys, show='headings')
    for key, title, width in columns:
        tree.heading(key, text=title)
        tree.column(key, width=width, minwidth=55, stretch=key == keys[-1])
    tree.tag_configure('주의', background='#fff0dc', foreground='#7c4000')
    sy = ttk.Scrollbar(table, orient='vertical', command=tree.yview)
    sx = ttk.Scrollbar(table, orient='horizontal', command=tree.xview)
    tree.configure(yscrollcommand=sy.set, xscrollcommand=sx.set)
    tree.grid(row=0, column=0, sticky='nsew')
    sy.grid(row=0, column=1, sticky='ns')
    sx.grid(row=1, column=0, sticky='ew')
    return tree


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title('보안관제Lite · 간단 버전 1.2')
        self.geometry('1200x590')
        self.minsize(820, 430)
        self.running = False
        self.closed = False
        self.busy = False
        self.generation = 0
        self.previous = None
        self.latest = None
        self.first_seen = {}
        self.http_receiver = None
        self.http_patterns = HttpPatterns()
        self.result = queue.Queue()
        self.poll_job = self.collect_job = None
        style = ttk.Style(self)
        style.theme_use('clam')
        style.configure('.', font=('맑은 고딕', 10))
        style.configure('Treeview', rowheight=29)
        body = ttk.Frame(self, padding=16)
        body.pack(fill='both', expand=True)
        body.columnconfigure(0, weight=1)
        body.rowconfigure(3, weight=1)
        top = ttk.Frame(body)
        top.grid(row=0, column=0, sticky='ew')
        ttk.Label(top, text='보안관제Lite', font=('맑은 고딕', 19, 'bold')).pack(side='left')
        self.button = ttk.Button(top, text='모니터링 시작', command=self.toggle)
        self.button.pack(side='right')
        self.reset_button = ttk.Button(top, text='로그 초기화', command=self.clear_log)
        self.reset_button.pack(side='right', padx=(0, 8))
        self.traffic = tk.StringVar(value='송신  —     수신  —')
        ttk.Label(body, textvariable=self.traffic, font=('맑은 고딕', 13), padding=(0, 15)).grid(row=1, column=0, sticky='w')
        ttk.Label(body, text='PC 전체 TCP 연결 · 연동한 서버의 HTTP 요청·응답').grid(row=2, column=0, sticky='w', pady=(0, 8))
        self.tabs = ttk.Notebook(body)
        self.tabs.grid(row=3, column=0, sticky='nsew')
        tcp_tab = ttk.Frame(self.tabs)
        self.http_tab = ttk.Frame(self.tabs)
        self.tabs.add(tcp_tab, text='TCP 연결')
        self.tabs.add(self.http_tab, text='HTTP 요청')
        self.tree = make_table(tcp_tab, (
            ('program', '프로그램 (PID)', 175), ('local', '내 PC 주소:포트', 165),
            ('remote', '상대 주소:포트', 165), ('observed', '최초 관측 시각', 162),
            ('state', '연결 상태', 110), ('verdict', '판정', 65), ('reason', '이유', 300),
        ))
        self.http_tree = make_table(self.http_tab, (
            ('time', '요청 시각', 154), ('client', '요청한 IP', 112), ('method', '메서드', 64),
            ('path', '요청 경로', 200), ('extension', '확장자', 64), ('status', '응답 코드', 82),
            ('request_bytes', '요청 길이 B', 88), ('response_bytes', '응답 길이 B', 88),
            ('duration', '응답 시간', 86), ('signal', '점검 신호', 175),
        ))
        self.http_status = tk.StringVar(value='모니터링을 시작하면 연동 서버의 HTTP 요청을 확인합니다.')
        http_label = ttk.Label(self.http_tab, textvariable=self.http_status, padding=(4, 6), wraplength=750)
        http_label.grid(row=1, column=0, sticky='w')
        self.status = tk.StringVar(value='시작 버튼을 누르면 실제 연결을 확인합니다.')
        status_label = ttk.Label(body, textvariable=self.status, padding=(0, 10), wraplength=780)
        status_label.grid(row=4, column=0, sticky='w')
        note = ttk.Label(body, text='송수신 속도는 PC 전체 합계입니다. HTTP 길이는 Content-Length가 있을 때 표시합니다.\n점검 신호는 관측된 패턴을 보여주며 공격 여부는 별도 확인이 필요합니다.', wraplength=780)
        note.grid(row=5, column=0, sticky='w')
        body.bind('<Configure>', lambda event: [label.configure(wraplength=max(100, event.width - 32)) for label in (status_label, note, http_label)])
        self.poll_job = self.after(100, self.poll)
        self.protocol('WM_DELETE_WINDOW', self.destroy)

    def cancel_collection(self):
        self.generation += 1
        if self.collect_job:
            self.after_cancel(self.collect_job)
            self.collect_job = None

    def clear_rows(self):
        self.latest = None
        self.first_seen.clear()
        self.tree.delete(*self.tree.get_children())

    def clear_log(self):
        self.cancel_collection()
        self.clear_rows()
        self.http_patterns.clear()
        self.http_tree.delete(*self.http_tree.get_children())
        if self.http_receiver is not None:
            self.http_receiver.discard()
            self.http_status.set('HTTP 로그를 초기화했습니다. 새 요청을 기다리는 중입니다.')
        elif not self.running:
            self.http_status.set('HTTP 로그를 초기화했습니다. 모니터링이 중지되어 있습니다.')
        self.status.set('로그를 초기화했습니다.')
        if self.running:
            self.collect_job = self.after(2000, self.collect, self.generation)

    def toggle(self):
        self.cancel_collection()
        self.running = not self.running
        self.previous = None
        self.button.configure(text='모니터링 중지' if self.running else '모니터링 시작')
        self.status.set('연결 정보를 읽는 중…' if self.running else '중지됨 · 마지막 목록을 표시합니다.')
        self.traffic.set('송신  —     수신  —')
        if self.running:
            self.clear_rows()
            self.http_patterns.clear()
            self.http_tree.delete(*self.http_tree.get_children())
            try:
                self.http_receiver = HttpReceiver()
            except OSError:
                self.http_status.set('HTTP 수집 포트를 열 수 없습니다. 다른 보안관제 Lite 창을 확인하세요.')
            else:
                self.http_status.set('연동 서버의 HTTP 요청을 기다리는 중입니다 · 127.0.0.1:3000')
            self.collect(self.generation)
        else:
            self.close_http()
            self.http_status.set('모니터링이 중지되어 있습니다 · 마지막 HTTP 목록을 표시합니다.')

    def close_http(self):
        if self.http_receiver is not None:
            self.http_receiver.close()
            self.http_receiver = None

    def poll_http(self):
        if self.http_receiver is None:
            return
        try:
            events = self.http_receiver.read()
        except OSError:
            self.close_http()
            self.http_status.set('HTTP 수집을 중지했습니다. 모니터링을 다시 시작하세요.')
            return
        if not events:
            return
        for event in events:
            signal = self.http_patterns.observe(event)
            values = (event.time.astimezone().strftime('%Y-%m-%d %H:%M:%S'), event.client,
                      event.method, event.path, event.extension or '—',
                      event.status if event.status is not None else '미완료',
                      event.request_bytes if event.request_bytes is not None else '—',
                      event.response_bytes if event.response_bytes is not None else '—',
                      f'{event.duration_ms} ms', signal or '—')
            self.http_tree.insert('', 0, values=values, tags=('주의',) if signal else ())
        items = self.http_tree.get_children()
        self.http_tree.delete(*items[300:])
        self.http_status.set(f'127.0.0.1:3000 · 최근 HTTP 요청 {min(len(items), 300)}개')

    def collect(self, generation):
        if not self.running or generation != self.generation:
            return
        self.collect_job = None
        if self.busy:
            self.collect_job = self.after(100, self.collect, generation)
            return
        self.busy = True

        def work():
            try:
                self.result.put((generation, snapshot(), None))
            except Exception as exc:
                self.result.put((generation, None, str(exc)))
        threading.Thread(target=work, daemon=True).start()

    def poll(self):
        try:
            generation, current, error = self.result.get_nowait()
        except queue.Empty:
            pass
        else:
            self.busy = False
            if self.running and generation == self.generation:
                if error:
                    self.running = False
                    self.close_http()
                    self.http_status.set('모니터링이 중지되어 있습니다 · 마지막 HTTP 목록을 표시합니다.')
                    self.button.configure(text='모니터링 시작')
                    self.clear_rows()
                    self.previous = None
                    self.traffic.set('송신  —     수신  —')
                    self.status.set(f'조회 실패: {error}. 권한 또는 네트워크 상태를 확인하세요.')
                else:
                    self.show(current)
                    self.collect_job = self.after(2000, self.collect, generation)
        self.poll_http()
        self.poll_job = self.after(100, self.poll)

    def destroy(self):
        if self.closed:
            return
        self.closed = True
        self.running = False
        self.close_http()
        self.cancel_collection()
        if self.poll_job:
            self.after_cancel(self.poll_job)
        super().destroy()

    def show(self, current):
        sent, received = rates(self.previous, current)
        self.traffic.set(f'송신  {sent / 1024:,.1f} KB/s     수신  {received / 1024:,.1f} KB/s' if self.previous else '송신·수신 속도 계산 중… 다음 갱신에서 표시합니다.')
        self.previous = self.latest = current
        selected = {tuple(self.tree.item(i, 'values')[:3]) for i in self.tree.selection()}
        position = self.tree.yview()[0]
        self.tree.delete(*self.tree.get_children())
        observed = current.observed_at.strftime('%Y-%m-%d %H:%M:%S')
        first_seen = {}
        for row in current.rows:
            address_pair = row.local, row.remote
            seen = self.first_seen.get(address_pair, observed)
            first_seen[address_pair] = seen
            values = (row.program, row.local, row.remote, seen, row.state, row.verdict, row.reason)
            item = self.tree.insert('', 'end', values=values, tags=(row.verdict,))
            if values[:3] in selected:
                self.tree.selection_add(item)
        self.first_seen = first_seen
        self.tree.yview_moveto(position)
        cautions = sum(row.verdict == '주의' for row in current.rows)
        self.status.set(f'연결 {len(current.rows)}개 · 정상 {len(current.rows) - cautions}개 · 주의 {cautions}개'
                        f' · 마지막 갱신 {current.observed_at:%H:%M:%S}')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--start', action='store_true', help='start monitoring when the window opens')
    parser.add_argument('--http', action='store_true', help='open the HTTP requests tab')
    parser.add_argument('--smoke-test', action='store_true')
    parser.add_argument('--report', default='smoke.json')
    args = parser.parse_args()
    app = App()
    if args.http:
        app.tabs.select(app.http_tab)
    if args.smoke_test:
        smoke_test(app, args.report)
        return
    if args.start:
        app.toggle()
    app.mainloop()


def smoke_test(app, report_path):
    """Verify two live samples using only a temporary loopback connection."""
    import socket
    report = {'started': True, 'live_local_connection_found': False, 'rates_updated': False}
    samples = []
    deadline = monotonic() + 15
    try:
        with ExitStack() as sockets:
            listener = sockets.enter_context(socket.socket())
            listener.bind(('127.0.0.1', 0))
            listener.listen(1)
            client = sockets.enter_context(socket.create_connection(listener.getsockname(), timeout=2))
            listener.settimeout(2)
            peer, _ = listener.accept()
            sockets.enter_context(peer)
            address = f'127.0.0.1:{listener.getsockname()[1]}'
            # Move a small local payload; no external server is contacted.
            client.sendall(b'local test')
            peer.recv(1024)
            app.toggle()

            def check():
                if app.latest and (not samples or app.latest.taken_at != samples[-1].taken_at):
                    samples.append(app.latest)
                if len(samples) < 2 and app.running and monotonic() < deadline:
                    app.after(100, check)
                    return
                report.update(live_local_connection_found=bool(app.latest and any(address in (r.local, r.remote) for r in app.latest.rows)),
                              rates_updated=len(samples) >= 2 and 'KB/s' in app.traffic.get(),
                              rows_rendered=len(app.tree.get_children()), single_window=True)
                app.quit()
            app.after(100, check)
            app.mainloop()
        Path(report_path).write_text(json.dumps(report, indent=2), encoding='utf-8')
    finally:
        app.destroy()
    if not report['live_local_connection_found'] or not report['rates_updated']:
        raise RuntimeError('실제 연결 수집 또는 연속 갱신 검증 실패')


if __name__ == '__main__':
    main()
