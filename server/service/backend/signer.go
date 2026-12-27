package backend

import (
	"bytes"
	"context"
	"encoding/pem"
	"time"

	"github.com/effective-security/trustyca/privpb"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/ca/pbconv"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/internal/events"
	"github.com/effective-security/trustyca/internal/metricskey"
	"github.com/effective-security/trustyca/server/service/shared"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/csr"
	"golang.org/x/crypto/ocsp"
	"google.golang.org/grpc/codes"
)

// csrPEMType is the PEM block type of a PKCS#10 request
const csrPEMType = "CERTIFICATE REQUEST"

// SignCertificate signs a certificate request with the issuer of the
// profile, resolved in the scope of the request (DESIGN.md section 6), and
// records the certificate with its issue event in one transaction. It signs
// end-entity certificates only: a CA profile is refused, since the
// certificate of a CA is signed by SignIssuerCertificate, which an Admin
// calls and an API key does not.
//
// Before the issuer signs, the certificate it would sign is built without a
// signature and its row and its event are validated as the DB validates
// them (core.PreviewCertificate, checkIssued): a request whose certificate
// the profile or the row refuses is an invalid argument, and nothing is
// signed, counted as issued or stored for it. The check uses no key and
// reads nothing, and the issuer signs the validity that was checked
// (core.CheckedCertificate.Sign). After it, the registration fails only on
// what the database alone knows: a certificate that is registered already,
// an org or a project that was removed since, or a database that does not
// answer. The certificate is signed by then and is not stored: the request
// fails, the failure is logged with the digest of the certificate, and the
// client asks again.
func (s *Service) SignCertificate(ctx context.Context, req *privpb.SignCertificateRequest) (*pb.CertificateResponse, error) {
	if req == nil || len(req.Request) == 0 {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	if req.Profile == "" {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing profile")
	}
	if len(req.Label) > model.MaxLenForName {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid label length")
	}
	err := s.requireCA(ctx)
	if err != nil {
		return nil, err
	}

	orgID, err := s.scope.Org(ctx, req.OrgID)
	if err != nil {
		return nil, err
	}
	projectID, err := s.scope.Project(ctx, orgID, req.ProjectID)
	if err != nil {
		return nil, err
	}

	pemReq, err := requestPEM(ctx, req.RequestFormat, req.Request)
	if err != nil {
		return nil, err
	}
	res, err := s.resolve(ctx, orgID, projectID, req.Profile, req.IssuerLabel)
	if err != nil {
		return nil, err
	}
	if res.Profile.CAConstraint.IsCA {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument,
			"profile %q is a CA profile: the certificate of a CA is signed with SignIssuerCertificate", req.Profile)
	}
	issuer := res.Issuer

	cr := csr.SignRequest{
		Request: pemReq,
		Profile: res.ProfileName,
		SAN:     req.SAN,
		Subject: subjectOf(req.Subject),
	}
	cr.Extensions, err = pbconv.ExtensionsFromPb(req.Extensions)
	if err != nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "%s", err.Error())
	}
	cr.NotBefore, err = parseTime(ctx, req.NotBefore, "NotBefore")
	if err != nil {
		return nil, err
	}
	cr.NotAfter, err = parseTime(ctx, req.NotAfter, "NotAfter")
	if err != nil {
		return nil, err
	}

	rec := &core.CertificateRecord{
		OrgID:     orgID,
		ProjectID: projectID,
		Profile:   req.Profile,
		Label:     req.Label,
		Metadata:  req.Metadata,
	}
	issuerLabel := issuer.Label()
	signStart := time.Now()
	// the row and the event of the certificate the issuer would sign, before
	// it signs
	checked, err := core.PreviewCertificate(res, rec, cr)
	if err == nil {
		err = checkIssued(certificateIssued(ctx, checked.Row, issuerLabel))
	}
	if err != nil {
		return nil, signCertificateError(ctx, res, rec, err)
	}
	mcert, err := checked.Sign(ctx)
	if err != nil {
		return nil, signCertificateError(ctx, res, rec, err)
	}
	metricskey.CACertIssued.IncrCounter(1, issuerLabel, req.Profile, orgID.String())

	registered, err := s.db.RegisterCertificate(ctx, mcert, certificateIssued(ctx, mcert, issuerLabel))
	if err != nil {
		logger.ContextKV(ctx, xlog.ERROR,
			"reason", "register_certificate",
			"issuer_id", res.Row.ID.UnderscoreString(),
			"issuer", issuerLabel,
			"sha256", mcert.Sha256,
			"err", err.Error())
		if db.IsUniqueViolation(err, db.UniqueCertificatePrefix) {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.AlreadyExists, "certificate is already registered")
		}
		return nil, shared.CallError(ctx, err, "failed to register certificate")
	}
	metricskey.CASignLatency.MeasureSince(signStart, issuerLabel, req.Profile)

	logger.ContextKV(ctx, xlog.NOTICE,
		"status", "signed",
		"id", registered.ID.UnderscoreString(),
		"org_id", registered.OrgID.UnderscoreString(),
		"project_id", registered.ProjectID.UnderscoreString(),
		"issuer_id", res.Row.ID.UnderscoreString(),
		"issuer", issuerLabel,
		"profile", registered.Profile,
		"subject", registered.Subject,
		"sha256", registered.Sha256,
	)
	return &pb.CertificateResponse{
		Certificate: registered.Pb(),
	}, nil
}

// certificateIssued returns the issue event of the row of a certificate an
// issuer signs with the profile of the row: the event that is recorded with
// the row, and the one that is checked before the signature
func certificateIssued(ctx context.Context, m *model.Certificate, issuerLabel string) *model.Event {
	return events.New(ctx, EventSource, pb.EventType_CertificateIssued, "Certificate issued").
		Org(m.OrgID).
		Project(m.ProjectID).
		Description("certificate %q issued by %q with profile %q", m.Subject, issuerLabel, m.Profile).
		Model()
}

// checkIssued validates the issue event of a certificate as the DB does
// before it records it with the row (db.CaDb.RegisterCertificate,
// model.Event.Validate): the text and the lengths of its columns. An event
// that is not valid is not the request's: its text is the service's, and
// its email is the one of the caller, which the trail does not hold when it
// is longer than its column.
func checkIssued(evt *model.Event) error {
	return errors.WithStack(xdb.Validate(evt))
}

// signCertificateError maps a failure to sign a certificate, or to check it
// before the signature: it is logged and counted, and an error the request
// causes is the client's, with its message
func signCertificateError(ctx context.Context, res *core.Resolution, rec *core.CertificateRecord, err error) error {
	issuerLabel := res.Issuer.Label()
	logger.ContextKV(ctx, xlog.WARNING,
		"reason", "sign",
		"issuer_id", res.Row.ID.UnderscoreString(),
		"issuer", issuerLabel,
		"profile", rec.Profile,
		"err", err.Error())
	metricskey.CAFailSignCert.IncrCounter(1, issuerLabel, rec.Profile, rec.OrgID.String())

	if isSignRequestError(err) {
		return httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "failed to sign certificate: %s", err.Error())
	}
	return signingError(ctx, err, "failed to sign certificate")
}

// SignOCSP signs an OCSP response for the certificate of the request:
// good for a registered certificate, revoked with the reason and time of its
// revocation, and unknown for a serial the issuer never registered.
func (s *Service) SignOCSP(ctx context.Context, req *pb.OCSPRequest) (*pb.OCSPResponse, error) {
	if req == nil || len(req.Der) == 0 {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	err := s.requireCA(ctx)
	if err != nil {
		return nil, err
	}
	ocspReq, err := ocsp.ParseRequest(req.Der)
	if err != nil || ocspReq.SerialNumber == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid request")
	}

	issuer, err := s.ocspIssuer(ctx, req.IKID, ocspReq)
	if err != nil {
		return nil, err
	}
	ikid := issuer.SubjectKID()
	serial := ocspReq.SerialNumber.String()

	oreq := &authority.OCSPSignRequest{
		SerialNumber: ocspReq.SerialNumber,
		Status:       authority.OCSPStatusGood,
		IssuerHash:   ocspReq.HashAlgorithm,
	}
	crt, err := s.db.GetCertificateByIssuerSerial(ctx, ikid, serial)
	switch {
	case err != nil && xdb.IsNotFoundError(err):
		oreq.Status = authority.OCSPStatusUnknown
	case err != nil:
		return nil, shared.CallError(ctx, err, "unable to get certificate")
	case crt.Status == pb.CertificateStatus_Revoked:
		revoked, err := s.db.GetRevoked(ctx, &query.GetRevokedRequest{CertificateID: crt.ID.UInt64()})
		if err != nil {
			if xdb.IsNotFoundError(err) {
				// a Revoked certificate always has its revocation: the two
				// are written in one transaction
				logger.ContextKV(ctx, xlog.ERROR,
					"reason", "revocation_missing",
					"id", crt.ID.UnderscoreString(),
					"ikid", ikid,
					"serial", serial)
				return nil, httperror.NewGrpcFromCtx(ctx, codes.Internal, "revocation record is missing")
			}
			return nil, shared.CallError(ctx, err, "unable to get revoked certificate")
		}
		oreq.Status = authority.OCSPStatusRevoked
		oreq.Reason = int(revoked.Reason)
		oreq.RevokedAt = revoked.RevokedAt.UTC()
	}

	logger.ContextKV(ctx, xlog.TRACE,
		"ikid", ikid,
		"serial", serial,
		"status", oreq.Status)

	der, err := issuer.SignOCSP(ctx, oreq)
	if err != nil {
		logger.ContextKV(ctx, xlog.ERROR,
			"reason", "sign_ocsp",
			"ikid", ikid,
			"serial", serial,
			"err", err.Error())
		return nil, signingError(ctx, err, "unable to sign OCSP")
	}
	metricskey.CAOcspSigned.IncrCounter(1, ikid, oreq.Status)

	return &pb.OCSPResponse{Der: der}, nil
}

// resolve returns the issuer and the profile of a sign request in the
// scope, mapping the registry errors to the status codes of the API: a
// missing profile or issuer is not found, a profile and an issuer that do
// not go together is a bad request, an issuer that does not sign is a
// precondition failure, and an issuer that does not load is internal.
func (s *Service) resolve(ctx context.Context, orgID, projectID xdb.ID, profile, issuerLabel string) (*core.Resolution, error) {
	return s.resolveRequest(ctx, &core.ResolveRequest{
		OrgID:       orgID,
		ProjectID:   projectID,
		Profile:     profile,
		IssuerLabel: issuerLabel,
	})
}

// resolveIssuer returns the issuer of the row with the profile, which is
// resolved in the scope of the issuer, for a request that names its signing
// issuer by ID: an issuer in memory that had the label before is not used.
// The errors are the ones of resolve.
func (s *Service) resolveIssuer(ctx context.Context, row *model.Issuer, profile string) (*core.Resolution, error) {
	return s.resolveRequest(ctx, &core.ResolveRequest{
		OrgID:       row.OrgID,
		ProjectID:   row.ProjectID,
		Profile:     profile,
		IssuerLabel: row.Label,
		Issuer:      row,
	})
}

// resolveRequest resolves the request and maps the errors for the caller
func (s *Service) resolveRequest(ctx context.Context, req *core.ResolveRequest) (*core.Resolution, error) {
	res, err := s.registry.Resolve(ctx, req)
	if err == nil {
		return res, nil
	}
	orgID, projectID, profile, issuerLabel := req.OrgID, req.ProjectID, req.Profile, req.IssuerLabel
	switch {
	case errors.Is(err, core.ErrProfileNotFound):
		return nil, httperror.NewGrpcFromCtx(ctx, codes.NotFound, "profile not found: %s", profile)
	case errors.Is(err, core.ErrIssuerNotFound):
		if issuerLabel != "" {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.NotFound, "issuer not found: %s", issuerLabel)
		}
		return nil, httperror.NewGrpcFromCtx(ctx, codes.NotFound, "issuer not found for profile: %s", profile)
	case errors.Is(err, core.ErrIssuerLabelRequired):
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "issuer label is required for profile: %s", profile)
	case errors.Is(err, core.ErrIssuerMismatch):
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "issuer %q does not serve the profile: %s", issuerLabel, profile)
	case errors.Is(err, core.ErrProfileNotAllowed):
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "issuer %q does not support the profile: %s", issuerLabel, profile)
	case errors.Is(err, core.ErrIssuerNotActive):
		return nil, preconditionFailed(ctx, "issuer is not active")
	}
	logger.ContextKV(ctx, xlog.ERROR,
		"reason", "load_issuer",
		"org_id", orgID.UnderscoreString(),
		"project_id", projectID.UnderscoreString(),
		"profile", profile,
		"issuer", issuerLabel,
		"err", err.Error())
	return nil, httperror.NewGrpcFromCtx(ctx, codes.Internal, "unable to load issuer")
}

// ocspIssuer resolves the issuer of an OCSP request by its key identifier
// (IKID) when the request has one, from the address of a public route, and
// otherwise by the hash of its key or of its name. Every hash in the request
// must be the one of that issuer.
func (s *Service) ocspIssuer(ctx context.Context, ikid string, ocspReq *ocsp.Request) (*authority.Issuer, error) {
	var issuer *authority.Issuer
	var row *model.Issuer
	var err error
	alg := ocspReq.HashAlgorithm
	byKey := len(ocspReq.IssuerKeyHash) > 0
	switch {
	case !byKey && len(ocspReq.IssuerNameHash) == 0:
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "issuer not specified")
	case ikid != "":
		issuer, row, err = s.registry.IssuerBySKID(ctx, ikid)
	case byKey:
		issuer, row, err = s.registry.IssuerByKeyHash(ctx, alg, ocspReq.IssuerKeyHash)
	default:
		issuer, row, err = s.registry.IssuerByNameHash(ctx, alg, ocspReq.IssuerNameHash)
	}
	if err == nil && !isIssuerOf(issuer, ocspReq) {
		err = errors.WithStack(core.ErrIssuerNotFound)
	}
	if err != nil {
		if errors.Is(err, core.ErrIssuerNotFound) || errors.Is(err, core.ErrIssuerNotActive) {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.NotFound, "issuer not found")
		}
		logger.ContextKV(ctx, xlog.ERROR,
			"reason", "load_issuer",
			"err", err.Error())
		return nil, httperror.NewGrpcFromCtx(ctx, codes.Internal, "unable to load issuer")
	}
	cfg, err := row.GetConfig()
	if err != nil {
		logger.ContextKV(ctx, xlog.ERROR,
			"reason", "load_issuer",
			"err", err.Error())
		return nil, httperror.NewGrpcFromCtx(ctx, codes.Internal, "unable to load issuer")
	}
	// the key of an issuer signs no OCSP response, and the AIA routes are public
	if cfg.DelegatedOcspProfile == "" {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.NotFound, "issuer not found")
	}
	return issuer, nil
}

// isIssuerOf reports whether the OCSP request names the issuer: the hash of the
// key and the hash of the name are both of it, where the request has them
func isIssuerOf(issuer *authority.Issuer, ocspReq *ocsp.Request) bool {
	alg := ocspReq.HashAlgorithm
	keyHash, nameHash := ocspReq.IssuerKeyHash, ocspReq.IssuerNameHash
	return (len(keyHash) == 0 || bytes.Equal(issuer.KeyHash(alg), keyHash)) &&
		(len(nameHash) == 0 || bytes.Equal(issuer.NameHash(alg), nameHash))
}

// requestPEM returns the PEM encoding of the certificate request
func requestPEM(ctx context.Context, format pb.EncodingFormat_Enum, request []byte) (string, error) {
	switch format {
	case pb.EncodingFormat_PEM:
		return string(request), nil
	case pb.EncodingFormat_DER:
		return string(pem.EncodeToMemory(&pem.Block{Type: csrPEMType, Bytes: request})), nil
	default:
		return "", httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "unsupported request format: %s", format.String())
	}
}

// subjectOf converts the subject override of a request
func subjectOf(subject *pb.X509Subject) *csr.X509Subject {
	if subject == nil {
		return nil
	}
	res := &csr.X509Subject{
		CommonName:   subject.CommonName,
		Names:        make([]csr.X509Name, len(subject.Names)),
		SerialNumber: subject.SerialNumber,
	}
	for i, n := range subject.Names {
		res.Names[i] = csr.X509Name{
			Country:            n.Country,
			Province:           n.State,
			Locality:           n.Locality,
			Organization:       n.Organisation,
			OrganizationalUnit: n.OrganisationalUnit,
			SerialNumber:       n.SerialNumber,
		}
	}
	return res
}

// signingError returns the status of a signing error that is not the
// request's; the caller logs the error. It is Internal, or a timeout when the
// request ended: httperror.Wrap would read the text of the error as a status
// of the caller, such as not found or a bad request.
func signingError(ctx context.Context, err error, msg string) error {
	if !core.IsProviderError(err) && errors.IsAny(err, context.DeadlineExceeded, context.Canceled) {
		return httperror.Timeout("%s", msg).WithContext(ctx)
	}
	return httperror.NewGrpcFromCtx(ctx, codes.Internal, "%s", msg)
}

// isSignRequestError returns true when the signing error is the request's,
// which a client can fix by changing it: what the authority refuses
// (csr.ErrInvalidRequest) and what the checks of the CA do
// (core.ErrInvalidIssuerRequest). Any other error is the issuer's, and the
// answer of a key provider always is.
func isSignRequestError(err error) bool {
	return !core.IsProviderError(err) &&
		(errors.Is(err, csr.ErrInvalidRequest) || errors.Is(err, core.ErrInvalidIssuerRequest))
}
