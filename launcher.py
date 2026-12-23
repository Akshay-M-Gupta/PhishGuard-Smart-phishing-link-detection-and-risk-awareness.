import os, secrets, sys, threading, webbrowser
from wsgiref.simple_server import make_server, WSGIRequestHandler
from django.core.wsgi import get_wsgi_application
from django.contrib.staticfiles.handlers import StaticFilesHandler
from pathlib import Path
os.environ['DJANGO_SETTINGS_MODULE']='config.settings'
os.environ['DJANGO_DEBUG']='1'
os.environ['DJANGO_SECRET_KEY']=secrets.token_urlsafe(48)
def main():
    application=StaticFilesHandler(get_wsgi_application())
    server=make_server('127.0.0.1',0,application,handler_class=WSGIRequestHandler)
    url='http://127.0.0.1:%d/' % server.server_port
    if '--smoke-test' in sys.argv:
        import urllib.request
        t=threading.Thread(target=server.serve_forever,daemon=True);t.start()
        try:
            for path in ['health/','','static/app.css']:
                with urllib.request.urlopen(url+path,timeout=60) as res:
                    assert res.status==200
            print('Local application smoke test passed')
        finally: server.shutdown();server.server_close()
        return
    print('Application ready at '+url+' — keep this window open. Press Ctrl+C to exit.')
    threading.Timer(.5,webbrowser.open,args=(url,)).start()
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()
if __name__=='__main__': main()
