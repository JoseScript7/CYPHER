FROM python:3.10-slim

WORKDIR /app

# Install packet capture dependencies (tcpdump, libpcap)
RUN apt-get update && apt-get install -y \
    libpcap-dev \
    tcpdump \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY src/ .

# Run with unbuffered output for standard Docker logging
CMD ["python", "-u", "sensor.py"]
