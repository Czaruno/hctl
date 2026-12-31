package adt

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const sampleSummaryHTML = `<html><body>
<a id="p_signout1" href="/myhome/31.0.0-39/access/signout.jsp?networkid=site12345&partner=adt">Sign Out</a>
<div id="p_siteName">Main Home</div>
<canvas id="ic_orb" orb="disarmed"></canvas>
<span class="p_boldNormalTextLarge">Disarmed. All Quiet.</span>
<input id="security_button_0" onclick="doSubmit('/myhome/31.0.0-39/quickcontrol/armDisarm.jsp?sat=abc-123-sat')"/>
<table>
  <tr class="p_listRow">
    <td><canvas class="p_ic_icon_device" icon="devStatOpen"></canvas></td>
    <td class="p_listRow"><a href="#">Front Door</a><div class="p_grayNormalText">Zone 1</div></td>
    <td>Online</td>
  </tr>
  <tr class="p_listRow">
    <td><canvas class="p_ic_icon_device" icon="devStatOK"></canvas></td>
    <td class="p_listRow"><a href="#">Kitchen Motion</a><div class="p_grayNormalText">Zone 4</div></td>
    <td>Online</td>
  </tr>
</table>
</body></html>`

const sampleSystemHTML = `<html><body><table>
  <tr class="p_listRow" onclick="goToUrl('device.jsp?id=10');">
    <td><canvas title="Online"></canvas></td>
    <td><a href="#">Front Door</a></td>
    <td>1</td>
    <td>Security</td>
    <td>Door/Window Sensor</td>
  </tr>
  <tr class="p_listRow" onclick="goToUrl('device.jsp?id=11');">
    <td><canvas title="Online"></canvas></td>
    <td><a href="#">Kitchen Motion</a></td>
    <td>4</td>
    <td>Security</td>
    <td>Motion Sensor</td>
  </tr>
</table></body></html>`

const sampleHistoryHTML = `<html><body><table id="myTable">
  <tr><td><span class="p_timestampText">Today 6:29 PM</span></td><td>Front Door (Zone 1) Opened</td></tr>
  <tr><td><span class="p_timestampText">Today 6:15 PM</span></td><td>System Disarmed</td></tr>
</table></body></html>`

func TestParseSummarySystemAndHistory(t *testing.T) {
	st := parseSummary(sampleSummaryHTML)
	if st.SiteID != "site12345" || st.SiteName != "Main Home" {
		t.Fatalf("unexpected site: id=%q name=%q", st.SiteID, st.SiteName)
	}
	if !st.GatewayOnline || st.Alarm != "disarmed" || st.SAT != "abc-123-sat" {
		t.Fatalf("unexpected status: %+v", st)
	}
	if len(st.Zones) != 2 || st.Zones[0].Slug != "front-door" || st.Zones[0].State != "Open" {
		t.Fatalf("unexpected zones: %+v", st.Zones)
	}
	sys := parseSystemZoneTypes(sampleSystemHTML)
	if sys[1].Type != "doorWindow" || sys[4].Type != "motion" {
		t.Fatalf("unexpected system zone types: %+v", sys)
	}
	hist := parseHistory(sampleHistoryHTML, 10)
	if len(hist) != 2 || hist[0].Time != "Today 6:29 PM" || !strings.Contains(hist[0].Detail, "Front Door") {
		t.Fatalf("unexpected history: %+v", hist)
	}
}

func TestLoginMFAAndArmDisarmMockPortal(t *testing.T) {
	t.Setenv("HCTL_CONFIG_DIR", t.TempDir())
	t.Setenv("HCTL_CACHE_DIR", t.TempDir())

	armedState := "Disarmed. All Quiet."
	trusted := false

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/myhome/access/signin.jsp":
			http.Redirect(w, r, "/myhome/31.0.0-39/access/signin.jsp", http.StatusTemporaryRedirect)
		case r.URL.Path == "/myhome/31.0.0-39/access/signin.jsp" && r.Method == http.MethodGet:
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`<form action="signin.jsp"></form>`))
		case r.URL.Path == "/myhome/31.0.0-39/access/signin.jsp" && r.Method == http.MethodPost:
			http.SetCookie(w, &http.Cookie{Name: "JSESSIONID", Value: "sess123", Path: "/myhome/31.0.0-39"})
			if !trusted {
				http.Redirect(w, r, "/myhome/31.0.0-39/mfa/mfaSignIn.jsp?workflow=challenge", http.StatusFound)
				return
			}
			http.Redirect(w, r, "/myhome/31.0.0-39/summary/summary.jsp", http.StatusFound)
		case r.URL.Path == "/myhome/31.0.0-39/mfa/mfaSignIn.jsp":
			_, _ = w.Write([]byte(`<script>window.g={mfa:{xPreAuthToken:'pre-tok',xLogin:'u@example.com',sat:'mfa-sat',proxyServletUrl:'/nga/serv/RunRRAProxy',xClientType:'web'}};</script>`))
		case r.URL.Path == "/myhome/31.0.0-39/nga/serv/RunRRAProxy":
			href := r.URL.Query().Get("href")
			w.Header().Set("Content-Type", "application/json")
			switch href {
			case "rest/icontrol/ui/client/multiFactorAuth":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"commands": map[string]any{
						"requestOtpForRegisteredProperty": map[string]any{
							"action": "rest/icontrol/ui/client/mfa/requestOtp",
							"params": map[string]any{"id": map[string]any{"options": []map[string]string{{"value": "EMAIL", "label": "Email"}}}},
						},
						"validateOtp": map[string]any{
							"action": "rest/icontrol/ui/client/mfa/validateOtp",
						},
					},
				})
			case "rest/icontrol/ui/client/mfa/requestOtp":
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "detail": "OK"})
			case "rest/icontrol/ui/client/mfa/validateOtp":
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "detail": "user=u&sig=abcdef"})
			case "rest/icontrol/ui/client/mfa/addTrustedDevice":
				trusted = true
				_ = json.NewEncoder(w).Encode(map[string]any{"code": 0, "detail": "OK"})
			}
		case r.URL.Path == "/myhome/31.0.0-39/access/PostSigninProcessServ":
			http.Redirect(w, r, "/myhome/31.0.0-39/summary/summary.jsp", http.StatusFound)
		case r.URL.Path == "/myhome/31.0.0-39/summary/summary.jsp", r.URL.Path == "/myhome/31.0.0-39/ajax/orb.jsp":
			body := strings.Replace(sampleSummaryHTML, "Disarmed. All Quiet.", armedState, 1)
			_, _ = w.Write([]byte(body))
		case r.URL.Path == "/myhome/31.0.0-39/system/system.jsp":
			_, _ = w.Write([]byte(sampleSystemHTML))
		case r.URL.Path == "/myhome/31.0.0-39/quickcontrol/armDisarm.jsp":
			_ = r.ParseForm()
			switch r.Form.Get("arm") {
			case "stay":
				armedState = "Armed Stay."
			case "off":
				armedState = "Disarmed. All Quiet."
			}
			_, _ = w.Write([]byte(`<div class="p_armDisarmWrapper">OK</div>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	c, err := newClient(Config{Host: srv.URL, Username: "u@example.com", Password: "pw"})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.cfg.Fingerprint) != fingerprintLength {
		t.Fatalf("expected fingerprint len %d, got %d", fingerprintLength, len(c.cfg.Fingerprint))
	}

	// First login triggers MFA.
	_, err = c.login(context.Background())
	var mfaErr *errMFARequired
	if !errors.As(err, &mfaErr) {
		t.Fatalf("expected errMFARequired, got %v", err)
	}
	opts, action, err := c.mfaRequestOTP(context.Background(), mfaErr.Challenge)
	if err != nil || len(opts) != 1 || opts[0].Value != "EMAIL" {
		t.Fatalf("mfaRequestOTP: opts=%+v err=%v", opts, err)
	}
	if err := c.mfaSendOTP(context.Background(), mfaErr.Challenge, action, "EMAIL"); err != nil {
		t.Fatalf("mfaSendOTP: %v", err)
	}
	summary, err := c.mfaValidateAndTrust(context.Background(), mfaErr.Challenge, "123456", "hctl-test")
	if err != nil || !strings.Contains(summary, "Main Home") {
		t.Fatalf("mfaValidateAndTrust failed: err=%v", err)
	}
	if !trusted {
		t.Fatal("expected addTrustedDevice to mark device trusted")
	}

	// Arm stay -> verify -> disarm -> verify.
	st, err := c.setArmMode(context.Background(), "stay", false)
	if err != nil || st.Alarm != "stay" {
		t.Fatalf("arm stay failed: st=%+v err=%v", st, err)
	}
	st, err = c.setArmMode(context.Background(), "disarmed", false)
	if err != nil || st.Alarm != "disarmed" {
		t.Fatalf("disarm failed: st=%+v err=%v", st, err)
	}
}
