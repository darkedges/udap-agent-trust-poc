FROM python:3.13-slim
WORKDIR /app
COPY poc/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r requirements.txt
COPY demo.py /app/demo.py
COPY test_demo.py /app/test_demo.py
COPY test_poc.py /app/test_poc.py
COPY test_poc_stack.py /app/test_poc_stack.py
COPY test_tls.py /app/test_tls.py
COPY test_pingfederate.py /app/test_pingfederate.py
COPY poc /app/poc
CMD ["python", "-m", "poc.app"]
