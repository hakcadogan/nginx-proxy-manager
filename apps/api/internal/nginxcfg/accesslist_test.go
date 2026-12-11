package nginxcfg

import (
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/nginx-proxy-waf/api/internal/models"
)

func TestRenderAccessListServerClient(t *testing.T) {
	id := uuid.MustParse("11111111-1111-1111-1111-111111111111")
	al := models.AccessList{
		ID: id, Name: "office", MatchSource: "client", Enabled: true,
		Items: []models.AccessListItem{
			{Directive: "allow", Value: "203.0.113.10"},
			{Directive: "allow", Value: "198.51.100.0/24"},
			{Directive: "deny", Value: "198.51.100.99"},
		},
	}
	out, err := RenderAccessListServer(al, "        ")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"allow 203.0.113.10;",
		"allow 198.51.100.0/24;",
		"deny 198.51.100.99;",
		"deny all;",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in:\n%s", want, out)
		}
	}
}

func TestRenderAccessListPeerGeoAndServer(t *testing.T) {
	id := uuid.MustParse("22222222-2222-2222-2222-222222222222")
	al := models.AccessList{
		ID: id, Name: "cloudflare-only", MatchSource: "peer", Enabled: true,
		Items: []models.AccessListItem{
			{Directive: "allow", Value: "173.245.48.0/20"},
			{Directive: "allow", Value: "2400:cb00::/32"},
		},
	}
	lists := map[string]models.AccessList{id.String(): al}
	used := map[string]bool{id.String(): true}
	geo, err := RenderAccessListGeoBlocks(lists, used)
	if err != nil {
		t.Fatal(err)
	}
	varName := AccessListGeoVar(id)
	if !strings.Contains(geo, "geo $realip_remote_addr $"+varName) {
		t.Fatalf("missing geo block:\n%s", geo)
	}
	if !strings.Contains(geo, "default 0;") {
		t.Fatalf("expected default 0 for allow-list:\n%s", geo)
	}
	if !strings.Contains(geo, "173.245.48.0/20 1;") {
		t.Fatalf("missing allow cidr:\n%s", geo)
	}
	srv, err := RenderAccessListServer(al, "        ")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(srv, "if ($"+varName+" = 0)") || !strings.Contains(srv, "return 403;") {
		t.Fatalf("peer server snippet:\n%s", srv)
	}
	if !strings.Contains(srv, "acme-challenge") {
		t.Fatalf("peer ACL must exempt ACME:\n%s", srv)
	}
}

func TestRenderAllWithAccessList(t *testing.T) {
	listID := uuid.MustParse("33333333-3333-3333-3333-333333333333")
	hostID := uuid.MustParse("44444444-4444-4444-4444-444444444444")
	al := models.AccessList{
		ID: listID, Name: "cf", MatchSource: "peer", Enabled: true,
		Items: CloudflareAccessListPreset()[:2],
	}
	h := models.ProxyHost{
		ID: hostID, PrimaryDomain: "acl.example.com",
		UpstreamScheme: "http", UpstreamHost: "backend.example.com", UpstreamPort: 8080,
		PathPrefix: "/", Enabled: true, ListenHTTP: true, ListenHTTPS: false,
		AccessListID: &listID, ClientMaxBodySize: "1m",
		ConnectTimeout: "5s", SendTimeout: "60s", ReadTimeout: "60s",
	}
	bundle, err := RenderAll(RenderInput{
		Hosts:       []models.ProxyHost{h},
		AccessLists: map[string]models.AccessList{listID.String(): al},
	})
	if err != nil {
		t.Fatal(err)
	}
	varName := AccessListGeoVar(listID)
	if !strings.Contains(bundle.Main, "geo $realip_remote_addr $"+varName) {
		t.Fatalf("main missing geo:\n%s", bundle.Main)
	}
	hostConf := bundle.ProxyHostFiles[hostID.String()+".conf"]
	if !strings.Contains(hostConf, "if ($"+varName+" = 0)") {
		t.Fatalf("host conf missing peer check:\n%s", hostConf)
	}
	if !strings.Contains(hostConf, "acme-challenge") {
		t.Fatalf("host conf missing ACME exempt:\n%s", hostConf)
	}
}

func TestCloudflarePresetValid(t *testing.T) {
	items := CloudflareAccessListPreset()
	if len(items) < 20 {
		t.Fatalf("expected full CF list, got %d", len(items))
	}
	al := models.AccessList{
		Name: "cloudflare-only", MatchSource: "peer", Enabled: true, Items: items,
	}
	if err := ValidateAccessList(al); err != nil {
		t.Fatal(err)
	}
}

func TestValidateAccessListRejectsEmptyEnabled(t *testing.T) {
	err := ValidateAccessList(models.AccessList{
		Name: "x", MatchSource: "client", Enabled: true, Items: nil,
	})
	if err == nil {
		t.Fatal("expected error")
	}
}
