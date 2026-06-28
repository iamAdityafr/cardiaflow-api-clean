package service

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/andrebarone77/cardiaflow-api/internal/auth"
	"github.com/gin-gonic/gin"
)

func setupRouter() *gin.Engine {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.Use(auth.AuthMiddleware())
	router.GET("/protected", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"userID": c.GetString("userID"),
		})
	})
	return router
}

func TestAuthMiddleware_Unauthorized(t *testing.T) {
	tests := []struct {
		name   string
		header string
	}{
		{name: "missing header", header: ""},
		{name: "invalid auth scheme", header: "Bear 123"},
		{name: "invalid bearer token", header: "Bearer invalid"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			router := setupRouter()
			req := httptest.NewRequest(http.MethodGet, "/protected", nil)
			if tt.header != "" {
				req.Header.Set("Authorization", tt.header)
			}
			w := httptest.NewRecorder()

			router.ServeHTTP(w, req)
			if w.Code != http.StatusUnauthorized {
				t.Fatalf("expected 401 but got: %d", w.Code)
			}
		})
	}
}
func TestAuthMiddleware_ValidToken(t *testing.T) {
	t.Setenv("JWT_SECRET", "testing")
	t.Setenv("JWT_EXPIRES_IN", "12h")

	router := setupRouter()

	token, err := auth.GenerateToken("abcxyz")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/protected", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()

	router.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 but got: %d", w.Code)
	}
	expected := `{"userID":"abcxyz"}`
	if w.Body.String() != expected {
		t.Fatalf("expected: %s but got: %s", expected, w.Body.String())
	}
}
