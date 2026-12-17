"""Paired UDP first-packet test. Run only via the private network namespace fixture."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import grpc, json, socket, subprocess, sys, time
sys.path.insert(0, "/usr/lib/greyward-security-context")
from greyward_security_context.proto.v1_8_0 import ui_pb2 as pb, ui_pb2_grpc as rpc

class Service(rpc.UIServicer):
    ready=False
    seen=0

    def Subscribe(self, request, context):
        self.ready=True
        return request

    def Ping(self, request, context):
        return pb.PingReply(id=request.id)

    def Notifications(self, request_iterator, context):
        while context.is_active():
            time.sleep(.1)
        return iter(())

    def AskRule(self, request, context):
        self.seen+=1
        time.sleep(.015)
        return pb.Rule(name="trial-"+str(self.seen), enabled=True, precedence=True,
                       action="allow" if request.dst_port == 53 else "deny",duration="once",
                       operator=pb.Operator(type="simple",operand="source.port",data=str(request.src_port)))

def run(workers):
    svc=Service()
    server=grpc.server(ThreadPoolExecutor(max_workers=5))
    rpc.add_UIServicer_to_server(svc,server)
    address="unix:///run/experiment.sock"
    server.add_insecure_port(address)
    server.start()
    conf=json.loads(Path('/etc/opensnitchd/default-config.json').read_text())
    conf['Server']['Address']=address
    conf.update(ProcMonitorMethod="proc", DefaultAction="deny",DefaultDuration="once",InterceptUnknown=True,LogLevel=1)
    conf['FwOptions']['QueueBypass']=False
    Path('/tmp/config').write_text(json.dumps(conf))
    proc=subprocess.Popen(['opensnitchd','--workers',str(workers),'--config-file','/tmp/config','--process-monitor-method','proc','--log-file','/tmp/daemon.log'],stdout=open('/tmp/stdout','w'),stderr=subprocess.STDOUT)
    try:
        for i in range(90):
            if svc.ready or proc.poll() is not None:break
            time.sleep(.1)
        assert svc.ready, 'no test connection'
        time.sleep(.5)
        sink=socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
        sink.bind(("test0",0))
        sink.settimeout(.05)
        def count(port):
            tx=0
            while True:
                try:d,addr=sink.recvfrom(28)
                except TimeoutError:return tx
                if len(d)==28 and d[0]==69 and d[9]==17 and addr[2]==4 and int.from_bytes(d[22:24],"big")==port:tx+=1
        limits=[]
        for port in [53, 5555]:
            assert count(port)==0
            for i in range(6):
                pair=[socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2)]
                for s in pair:s.sendto(b'paired-test',('198.18.0.2',port))
                time.sleep(.2)
                for s in pair:s.close()
            limits.append(count(port))
        print(workers,'workers',svc.seen,'decisions',limits,flush=True)
        assert limits[1] == 0 and 0 < limits[0] <= 12
        if workers == 1:
            assert limits[0] == 12 and svc.seen == 24
    except Exception:
        for p in ['/tmp/stdout','/tmp/daemon.log']:
            if Path(p).exists():print(Path(p).read_text()[-580:])
        raise
    finally:
        proc.terminate()
        try:proc.wait(timeout=5)
        except subprocess.TimeoutExpired:proc.kill()
        server.stop(0)
if __name__=="__main__":
    assert {name for _,name in socket.if_nameindex()}=={'lo','test0'}
    run(int(sys.argv[1]))
