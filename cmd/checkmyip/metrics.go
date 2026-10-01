package main

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type requestMetrics struct {
	enabled              bool
	registry             *prometheus.Registry
	requestsByProtocol   *prometheus.CounterVec
	requestsByIP         *prometheus.CounterVec
	requestsByIPAndProto *prometheus.CounterVec
}

var metrics = newRequestMetrics()

func newRequestMetrics() *requestMetrics {
	registry := prometheus.NewRegistry()
	requestsByProtocol := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "checkmyip_requests_total",
		Help: "Total number of CheckMyIP lookups, grouped by protocol.",
	}, []string{"protocol"})
	requestsByIP := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "checkmyip_requests_by_ip_total",
		Help: "Total number of CheckMyIP lookups, grouped by client IP.",
	}, []string{"ip"})
	requestsByIPAndProto := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "checkmyip_requests_by_ip_protocol_total",
		Help: "Total number of CheckMyIP lookups, grouped by client IP and protocol.",
	}, []string{"ip", "protocol"})
	registry.MustRegister(requestsByProtocol, requestsByIP, requestsByIPAndProto)
	return &requestMetrics{
		enabled:              true,
		registry:             registry,
		requestsByProtocol:   requestsByProtocol,
		requestsByIP:         requestsByIP,
		requestsByIPAndProto: requestsByIPAndProto,
	}
}

func (metrics *requestMetrics) record(info response) {
	if !metrics.enabled {
		return
	}
	metrics.requestsByProtocol.WithLabelValues(info.Protocol).Inc()
	metrics.requestsByIP.WithLabelValues(info.IP).Inc()
	metrics.requestsByIPAndProto.WithLabelValues(info.IP, info.Protocol).Inc()
}

func (metrics *requestMetrics) handler() http.Handler {
	return promhttp.HandlerFor(metrics.registry, promhttp.HandlerOpts{})
}
