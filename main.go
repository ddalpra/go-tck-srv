package main

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
)

const (
	keycloakURL = "http://172.127.29.202:8180"
	realm       = "ticket"
)

var verifier *oidc.IDTokenVerifier

func main() {
	ctx := context.Background()

	// Inizializza il provider OIDC (Keycloak)
	issuerURL := fmt.Sprintf("%s/realms/%s", keycloakURL, realm)
	provider, err := oidc.NewProvider(ctx, issuerURL)
	if err != nil {
		log.Fatalf("Impossibile connettersi a Keycloak: %v", err)
	}

	// Configura il verificatore (accetta token d'accesso generici del realm)
	// ClientIDConfig vuoto permette di validare i token senza vincolarsi a un singolo client_id front-end
	config := &oidc.Config{
		SkipClientIDCheck: true,
	}
	verifier = provider.Verifier(config)

	mux := http.NewServeMux()

	// Rotta pubblica
	mux.HandleFunc("GET /public", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("Contenuto pubblico, visibile a tutti!"))
	})

	// Rotta protetta
	mux.Handle("GET /protected", AuthMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("Contenuto protetto! Il token Keycloak è valido."))
	})))

	fmt.Println("Server in ascolto sulla porta :9081...")
	log.Fatal(http.ListenAndServe(":9081", mux))
}

// AuthMiddleware valida il Bearer Token usando go-oidc
func AuthMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			http.Error(w, "Header Authorization mancante", http.StatusUnauthorized)
			return
		}

		parts := strings.Split(authHeader, " ")
		if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
			http.Error(w, "Formato Authorization non valido. Usa 'Bearer <token>'", http.StatusUnauthorized)
			return
		}

		tokenString := parts[1]

		// Valida la firma, la scadenza e l'issuer del token
		idToken, err := verifier.Verify(r.Context(), tokenString)
		if err != nil {
			http.Error(w, fmt.Sprintf("Token non valido o scaduto: %v", err), http.StatusUnauthorized)
			return
		}

		// (Opzionale) Estrai i claims se hai bisogno di leggere i ruoli o l'utente
		var claims map[string]interface{}
		if err := idToken.Claims(&claims); err != nil {
			http.Error(w, "Impossibile decodificare i claims del token", http.StatusInternalServerError)
			return
		}

		// Salva i claims nel contesto della richiesta
		ctx := context.WithValue(r.Context(), "user_claims", claims)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
