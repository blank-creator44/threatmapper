FROM golang:1.25.5-trixie AS build
LABEL deepfence.role=system
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /feed-aggregator .

FROM gcr.io/distroless/static-debian12:nonroot
LABEL deepfence.role=system
COPY --from=build /feed-aggregator /feed-aggregator
# default: run continuously on the poll interval (override with --once for a one-shot)
ENTRYPOINT ["/feed-aggregator"]
