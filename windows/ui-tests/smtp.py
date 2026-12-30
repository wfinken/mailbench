"""A pretend SMTP server on port 2525, so the UI tests have a session to show. Delivers nothing."""
import socketserver

class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b'220 lab.example ESMTP\r\n')
        for line in self.rfile:
            verb = line.split()[0].upper() if line.split() else b''
            if verb == b'EHLO':
                self.wfile.write(b'250-lab.example\r\n250-PIPELINING\r\n250-SIZE 26214400\r\n250 8BITMIME\r\n')
            elif verb == b'QUIT':
                self.wfile.write(b'221 bye\r\n')
                return
            else:
                self.wfile.write(b'502 not implemented\r\n')

socketserver.ThreadingTCPServer(('127.0.0.1', 2525), Handler).serve_forever()
