from http_sniffer import HTTPSniffer
import time

sniffer = HTTPSniffer()
sniffer.start()

# TEST GET
get_request = "GET /login?username=admin&password=12345 HTTP/1.1\r\nHost: test\r\n\r\n"

# TEST POST
post_request = "POST /login HTTP/1.1\r\nHost: test\r\n\r\nusername=admin&password=12345"

# TEST BASIC AUTH
basic = "GET / HTTP/1.1\r\nAuthorization: Basic YWRtaW46cGFzc3dvcmQ=\r\n\r\n"

sniffer.submit_test_data(get_request)
sniffer.submit_test_data(post_request)
sniffer.submit_test_data(basic)

time.sleep(1)

print(sniffer.get_captured_data())

sniffer.stop()

