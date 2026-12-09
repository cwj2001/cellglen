package server

import (
	"github.com/cwj2001/cellglen/internal/datagateway"
	"net/http"
)

func (s *sandboxGateway) proxy(w http.ResponseWriter, r *http.Request) {
	datagateway.NewHandler(func(id string) (datagateway.DataTarget, error) {
		node, err := s.router.resolve(id)
		if err != nil {
			return nil, err
		}
		return node.service, nil
	}).ServeHTTP(w, r)
}
