FROM alpine:3.19
RUN apk add --no-cache python3 curl tcpdump iproute2 iputils iperf3 bind-tools
WORKDIR /app
COPY app.py /app/app.py
CMD ["python3", "-u", "/app/app.py"]
