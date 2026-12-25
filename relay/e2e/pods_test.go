package e2e

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/DIMO-Network/cloudevent"
	"github.com/DIMO-Network/model-garage/pkg/vss"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/jackc/pgx/v5"
	"github.com/nats-io/nats-server/v2/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/DIMO-Network/node-services/internal/s3test"
	"github.com/DIMO-Network/node-services/internal/testenv"
)

// images names the images to run instead of the programs built from the source,
// with a %s for the program: "dimozone/%s:dev". Each then runs as in its pod:
// nothing to write to but /tmp, no privileges, the pod's user and memory, and no
// name server, so that what it would fetch from outside fails here and not on a node.
var images = os.Getenv("E2E_IMAGES")

// pod is what dimo-node gives a program, or for the relay its chart here.
type pod struct{ user, memory string }

var pods = map[string]pod{
	"dauth":      {"1000:1001", "256m"},
	"din":        {"10001:10001", "2g"},
	"dq":         {"1000:1001", "6g"},
	"vt":         {"1000:1001", "512m"},
	"node-relay": {"65532:65532", "512m"},
}

// podCommand runs name's image with args and env. Files that env names are mounted.
func podCommand(t *testing.T, name string, p pod, args, env []string) *exec.Cmd {
	t.Helper()
	docker := "docker"
	if d := os.Getenv("E2E_DOCKER"); d != "" {
		docker = d
	}
	mounted := func(name, content string) string {
		f := file(t, name, []byte(content))
		require.NoError(t, os.Chmod(f, 0o644)) // for the pod's user
		return f + ":/etc/" + name + ":ro"
	}
	container := "e2e-" + strings.ToLower(rand.Text())
	run := []string{"run", "--rm", "--name", container, "--network", "host", "--read-only", "--user", p.user, "--memory", p.memory,
		"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--security-opt", "label=disable", "--tmpfs", "/tmp:rw,mode=1777", "--tmpfs", "/tmp/duckdb:rw,mode=1777",
		"-v", mounted("resolv.conf", ""), "-v", mounted("hosts", "127.0.0.1 localhost "+sts+" dauth."+hostname+"\n")}
	for _, e := range env {
		k, v, _ := strings.Cut(e, "=")
		if k == "HTTPS_PROXY" { // its hosts file has the names
			continue
		}
		if k == "SSL_CERT_FILE" { // the public CAs, where the image has them
			require.NoError(t, os.Chmod(v, 0o644))
			run = append(run, "-v", v+":/etc/ssl/certs/ca-certificates.crt:ro")
			continue
		}
		if fi, err := os.Stat(v); err == nil && fi.Mode().IsRegular() && strings.HasPrefix(v, os.TempDir()) {
			require.NoError(t, os.Chmod(v, 0o644)) // as a pod's secrets are
			in := fmt.Sprintf("/mnt/%s/%s", k, filepath.Base(v))
			run = append(run, "-v", v+":"+in+":ro")
			e = k + "=" + in
		}
		run = append(run, "-e", e)
	}
	t.Cleanup(func() { _ = exec.Command(docker, "rm", "-f", container).Run() })
	return exec.Command(docker, append(append(run, fmt.Sprintf(images, name)), args...)...)
}

// sts is where AWS's own clients trade a pod's token for credentials.
const sts = "sts." + s3test.Region + ".amazonaws.com"

// roleEnv is the environment of a pod with role: the token file that EKS gives it. A
// pod's hosts file leads sts and the node's dauth here, on the port that their URLs
// have. A program that runs outside of an image would find the real STS under that
// name, so it gets the role as EKS Pod Identity gives it.
func roleEnv(t *testing.T, c *customer, role *s3test.Role) map[string]string {
	t.Helper()
	if images == "" {
		return role.PodIdentity()
	}
	l, err := net.Listen("tcp", "127.0.0.1:443")
	require.NoError(t, err, "sysctl -w net.ipv4.ip_unprivileged_port_start=443")
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	crt := must(c.web.Sign(&x509.Certificate{PublicKey: &key.PublicKey, DNSNames: []string{sts, "dauth." + hostname}, NotAfter: time.Now().Add(time.Hour)}))
	dauth := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(must(url.Parse("https://dauth." + hostname)))
			r.Out.Host = r.In.Host
		},
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: x509.NewCertPool()},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, network, c.dauth)
			},
		},
	}
	dauth.Transport.(*http.Transport).TLSClientConfig.RootCAs.AddCert(c.web.Root)
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == sts {
			role.STS().ServeHTTP(w, r)
			return
		}
		dauth.ServeHTTP(w, r)
	}))
	_ = s.Listener.Close()
	s.Listener = l
	s.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{crt.Raw, c.web.Intermediate.Raw}, PrivateKey: key}}}
	s.StartTLS()
	t.Cleanup(s.Close)
	env := role.TokenFile(t)
	delete(env, "AWS_ENDPOINT_URL_STS")
	maps.DeleteFunc(env, func(_, v string) bool { return v == "" || v == os.DevNull }) // a pod has no files and keys to hide
	env["AWS_REGION"], env["AWS_DEFAULT_REGION"], env["AWS_STS_REGIONAL_ENDPOINTS"] = s3test.Region, s3test.Region, "regional"
	return env
}

func startNATS(t *testing.T) string {
	t.Helper()
	s, err := server.NewServer(&server.Options{Host: "127.0.0.1", Port: -1, JetStream: true, StoreDir: t.TempDir(), NoSigs: true, NoLog: true})
	require.NoError(t, err)
	go s.Start()
	t.Cleanup(func() { s.Shutdown(); s.WaitForShutdown() })
	require.True(t, s.ReadyForConnections(30*time.Second))
	return s.ClientURL()
}

// A node on AWS as dimo-node renders it: din, its maintenance, the materializer, the
// query fleet, dauth and vt, with the settings and the role of their pods and no keys.
// A car's readings, one payload too large for its row, come back through dq. Then all
// are stopped as pods are.
func TestNodeOnAWS(t *testing.T) {
	const bucket, kmsKey = "node", "arn:aws:kms:" + s3test.Region + ":000000000000:key/00000000-0000-0000-0000-000000000000"
	role := s3test.StartRole(t, s3test.Start(t, bucket), time.Hour)
	nats := startNATS(t)
	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	spill := "/tmp/duckdb" // a volume of the pod's
	if images == "" {
		spill = t.TempDir()
	}
	// What the pods of din and dq share.
	storage := []string{"S3_AWS_REGION=" + s3test.Region, "S3_ENDPOINT=" + role.Endpoint, "BLOB_BUCKET=" + bucket, "DUCKLAKE_DATA_PATH=s3://" + bucket + "/lake/",
		"LAKE_ENCRYPTION_ENABLED=true", "BLOB_ENCRYPTION_KEY=" + base64.StdEncoding.EncodeToString(secret), "DUCKDB_TEMP_DIRECTORY=" + spill, "NATS_URL=" + nats,
		"S3_KMS_KEY_ID=" + kmsKey}
	c := newCustomer(t, 20, 40, "1s")
	for k, v := range roleEnv(t, c, role) {
		storage = append(storage, k+"="+v)
	}
	din := append([]string{"NATS_MODE=external", "BLOB_PREFIX=cloudevent/blobs/", "DECODESTREAM_ENABLED=true", "FINGERPRINT_VALIDATION=true",
		"LAKE_MAINTENANCE_ENABLED=false", "LAKE_MAINTENANCE_INTERVAL=2s", "LAKE_SNAPSHOT_RETENTION=72h", "LAKE_TARGET_FILE_SIZE=512MB", "LAKE_ROW_GROUP_SIZE=16384",
		"LAKE_WRITER_CONNECTIONS=2", "DUCKDB_MAX_TEMP_DIRECTORY_SIZE=4608MiB", "DUCKDB_MEMORY_LIMIT=1GB", "GOMEMLIMIT=980MiB", "NATS_STREAM_MAX_BYTES=268435456", "SIGNALS_MAX_BYTES=268435456", "EVENTS_MAX_BYTES=268435456",
		"DOCUMENT_SIZE_THRESHOLD=20000"}, storage...) // a node's is 1 MiB

	c.dinEnv = append(din, "ERASE_DIRECTORY_URL=")
	r := newRigOf(t, c)
	base := "https://dauth." + hostname
	reach := c.reach(t)
	programs := map[string]*output{"din": r.node.dinLog}
	stops := []*exec.Cmd{r.node.dinCmd}
	run := func(name, program string, args []string, env ...string) {
		t.Helper()
		cmd, out := start(t, program, args, append(env, reach...)...)
		programs[name], stops = out, append(stops, cmd)
	}

	maintenance := port(t)
	run("din-maintenance", "din", []string{"maintain"}, append(din, "DUCKLAKE_CATALOG_DSN="+r.node.lake, "OPS_ADDRESS=127.0.0.1:"+maintenance, "ERASE_DIRECTORY_URL="+r.directory)...)
	dq := func(name string, materializer bool, env ...string) string {
		t.Helper()
		api, grpc, mon := port(t), port(t), port(t)
		env = append(env, "PORT="+api, "GRPC_PORT="+grpc, "MON_PORT="+mon, "PUBLIC_BASE_URL=http://127.0.0.1:"+api, "DUCKLAKE_CATALOG_DSN="+r.node.lake,
			fmt.Sprintf("MATERIALIZER_ENABLED=%t", materializer), fmt.Sprintf("DUCKLAKE_READ_ONLY=%t", !materializer),
			"TOKEN_AUDIENCE=dq", "TOKEN_EXCHANGE_ISSUER_URL="+base+"/exchange", "TOKEN_EXCHANGE_JWK_KEY_SET_URL="+base+"/exchange/keys", "DIRECTORY_URL="+r.directory,
			"DIMO_REGISTRY_CHAIN_ID=137", "VEHICLE_NFT_ADDRESS="+contract, "AFTERMARKET_NFT_ADDRESS=0x9c94C395cBcBDe662235E0A9d3bB87Ad708561BA",
			"SYNTHETIC_NFT_ADDRESS=0x4804e8D1661cd1a1e5dDdE1ff458A7f878c0aC6D", "DUCKDB_S3_ENABLED=true", "DUCKDB_MAX_CONNS=12", "DUCKDB_THREADS=4",
			"DUCKDB_MEMORY_LIMIT=1GiB", "FETCH_GRPC_REQUIRE_JWT=true")
		run(name, "dq", nil, append(env, storage...)...)
		return "http://127.0.0.1:" + api
	}
	writer := dq("dq-materializer", true, "MATERIALIZER_POLL_INTERVAL=1s", "MATERIALIZER_ROLLUP_INTERVAL=1s", "MATERIALIZER_DAILY_ROLLUP_MODE=on",
		"DUCKDB_MAX_TEMP_DIRECTORY_SIZE=16GiB", "DUCKDB_QUERY_MAX_TEMP_DIRECTORY_SIZE=2GiB", "DUCKDB_QUERY_MEMORY_LIMIT=1GiB", "LATEST_KV_WRITE_ENABLED=true", "LATEST_KV_COVERAGE=true")
	waitFor(t, http.DefaultClient, writer+"/ready")
	reader := dq("dq", false, "DUCKDB_MAX_TEMP_DIRECTORY_SIZE=18GiB", "DUCKDB_PROFILE_READS=true", "LAKE_ROLLUP_DAILY_SERVING=true",
		"LATEST_KV_NEGATIVE=serve", "LATEST_KV_READ_MODE=serve", "LATEST_KV_READ_MODE_EXTENDED=serve")
	waitFor(t, http.DefaultClient, reader+"/ready")

	// vt takes the name of its schema, vt, for the database's too. On a node they are the same.
	db := must(url.Parse(testenv.Need(t, testenv.PostgresURL)))
	sql := func(q string) error {
		conn, err := pgx.Connect(context.Background(), db.String())
		if err != nil {
			return err
		}
		defer conn.Close(context.Background()) //nolint:errcheck
		_, err = conn.Exec(context.Background(), q)
		return err
	}
	require.NoError(t, sql("CREATE DATABASE vt"), "it is this test's own, and is left when the test is killed")
	t.Cleanup(func() { assert.NoError(t, sql("DROP DATABASE vt WITH (FORCE)")) })
	password, _ := db.User.Password()
	vtPort, vtIdentity := port(t), r.identity(t)
	vt := []string{"PORT=" + vtPort, "MON_PORT=" + port(t), "SERVICE_NAME=vt", "PUBLIC_URL=https://vt." + hostname, "DAUTH_URL=" + base, "ORG_HOST_URL=" + r.orgHost,
		"IDENTITY_ISSUER=" + base + "/signin", "IDENTITY_JWKS_URL=" + base + "/signin/keys", "VT_DID=" + vtIdentity.DID, "VT_KEY_FILE=" + file(t, "key.pem", []byte(keyPEM(vtIdentity.Key))),
		"DB_HOST=" + db.Hostname(), "DB_PORT=" + db.Port(), "DB_USER=" + db.User.Username(), "DB_PASSWORD=" + password, "DB_NAME=vt", "DB_SSL_MODE=disable",
		"DB_MAX_OPEN_CONNECTIONS=8", "DB_MAX_IDLE_CONNECTIONS=8", "MAX_WEBHOOK_FAILURE_COUNT=5", "NATS_MODE=exclusive", "NATS_URL=" + nats,
		"NATS_SIGNALS_MAX_BYTES=67108864", "NATS_EVENTS_MAX_BYTES=67108864", "NATS_AUDIT_MAX_BYTES=67108864", "NATS_DLQ_MAX_BYTES=67108864", "NATS_CONFIG_AUDIT_MAX_BYTES=67108864"}
	migrate, out := start(t, "vt", []string{"-migrate-only"}, append(vt, reach...)...)
	require.NoError(t, migrate.Wait(), out.String())
	run("vt", "vt", nil, vt...)
	waitFor(t, http.DefaultClient, "http://127.0.0.1:"+vtPort+"/health")

	// A reading, then one so long that din puts it in the bucket.
	owner := &cli{t: t, d: r.dimo, home: t.TempDir()}
	person := owner.create("--org-host", r.orgHost)
	car := r.connect(owner, person, 1)[0]
	produceFor(t, r.kafka, token, 41)
	key := fmt.Sprintf("did:erc721:137:%s:%d", contract, token)
	now := time.Now()
	codes := `["` + strings.Repeat("P0420", 6000) + `"]`
	require.NoError(t, r.kafka.ProduceSync(t.Context(), &kgo.Record{Topic: signals, Key: []byte(key), Value: must(json.Marshal(vss.PackSignals(cloudevent.CloudEventHeader{
		SpecVersion: "1.0", ID: "large", Source: "0xConnection", Producer: "did:erc721:137:0x9c94C395cBcBDe662235E0A9d3bB87Ad708561BA:7",
		Subject: key, Time: now, Type: cloudevent.TypeSignals, DataContentType: "application/json", DataVersion: "v1"},
		[]vss.Signal{{Data: vss.SignalData{Timestamp: now, Name: "obdDTCList", ValueString: codes}}})))}).FirstErr())

	here := &cli{t: t, d: &dimo{directory: r.directory, dauth: base}, home: owner.home, env: reach}
	ask := func(abilities, query string) string {
		out, err := here.try("query", "--did", person, "--vehicle", car, "--abilities", abilities, "--dq", reader, "--query", query)
		if err != nil {
			return "error: " + out
		}
		return out
	}
	latest := func() string {
		return ask("telemetry:read,health:read", `query($subject:String!){ signalsLatest(subject:$subject){ speed{ value } obdDTCList{ value } } }`)
	}
	both := func(answer string) bool {
		return strings.Contains(answer, `"value":41`) && strings.Contains(answer, "P0420")
	}
	var last string
	if !assert.Eventually(t, func() bool {
		last = latest()
		return both(last)
	}, 90*time.Second, time.Second, "the reading of the large payload") {
		t.Fatalf("%.500s", last)
	}
	last = ask("raw:read", `query($subject:String!){ latestCloudEvent(subject:$subject){ data dataUrl } }`)
	assert.Greater(t, len(last), 20000, "the large payload itself: %.200s", last)
	assert.NotContains(t, last, "error")

	// Maintenance compacts what is there, more than once.
	cycle := regexp.MustCompile(`(?m)^din_lake_last_successful_cycle_timestamp_seconds (\S+)$`)
	cycles := map[string]bool{}
	require.Eventually(t, func() bool {
		resp, err := http.Get("http://127.0.0.1:" + maintenance + "/metrics")
		if err != nil {
			return false
		}
		defer resp.Body.Close() //nolint:errcheck
		if m := cycle.FindSubmatch(must(io.ReadAll(resp.Body))); m != nil && !bytes.Equal(m[1], []byte("0")) {
			cycles[string(m[1])] = true
		}
		return len(cycles) >= 3
	}, 60*time.Second, 200*time.Millisecond)
	assert.True(t, both(latest()), "after the maintenance")
	blobs, err := s3test.Client(role.Backend).ListObjectsV2(t.Context(), &s3.ListObjectsV2Input{Bucket: aws.String(bucket), Prefix: aws.String("cloudevent/blobs/")})
	require.NoError(t, err)
	assert.Len(t, blobs.Contents, 1, "din put the large payload in the bucket")
	assert.Zero(t, role.Refused(), "requests to S3 without the role's credentials")
	assert.Equal(t, []string{kmsKey}, slices.Collect(maps.Keys(role.KMSKeys())), "every object is under the node's key")

	for _, cmd := range stops {
		require.NoError(t, cmd.Process.Signal(syscall.SIGTERM))
	}
	for _, cmd := range stops {
		assert.NoError(t, cmd.Wait(), "%s", filepath.Base(cmd.Path))
	}
	for name, out := range programs {
		for line := range strings.Lines(out.String()) {
			assert.NotRegexp(t, `"level":"(error|fatal|panic)"|read-only file system|permission denied`, line, name)
		}
	}
}
