FROM golang:1.25.5-trixie AS build
LABEL deepfence.role=system
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /ciem-collector .

FROM gcr.io/distroless/static-debian12:nonroot
LABEL deepfence.role=system
COPY --from=build /ciem-collector /ciem-collector
ENTRYPOINT ["/ciem-collector"]
