# 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
FROM golang:1.22 AS build
WORKDIR /src
COPY . .
RUN CGO_ENABLED=0 go build -buildvcs=false -mod=vendor -o /certinfo .

FROM debian:11-slim
COPY --from=build /certinfo /usr/local/bin/certinfo
ENTRYPOINT ["certinfo"]
