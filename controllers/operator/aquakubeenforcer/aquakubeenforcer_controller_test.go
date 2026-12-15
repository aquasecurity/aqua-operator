package aquakubeenforcer

import (
	"context"
	"testing"

	aquasecurityv1alpha1 "github.com/aquasecurity/aqua-operator/apis/aquasecurity/v1alpha1"
	operatorv1alpha1 "github.com/aquasecurity/aqua-operator/apis/operator/v1alpha1"
	"github.com/aquasecurity/aqua-operator/pkg/consts"
	. "github.com/onsi/gomega"
	admissionv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation/field"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/record"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
)

const testNamespace = "aqua"

var crKey = types.NamespacedName{Name: "aqua", Namespace: testNamespace}

func newTestCR() *operatorv1alpha1.AquaKubeEnforcer {
	return &operatorv1alpha1.AquaKubeEnforcer{
		ObjectMeta: metav1.ObjectMeta{Name: crKey.Name, Namespace: crKey.Namespace, UID: "test-uid", Generation: 1},
		Spec: operatorv1alpha1.AquaKubeEnforcerSpec{
			Config: operatorv1alpha1.AquaKubeEnforcerConfig{
				GatewayAddress: "aqua-gateway.aqua:8443",
				ClusterName:    "test-cluster",
			},
			Token: "test-token",
		},
	}
}

func newTestReconciler(t *testing.T, c func(client.Client) client.Client, objs ...client.Object) (*AquaKubeEnforcerReconciler, *record.FakeRecorder) {
	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, operatorv1alpha1.AddToScheme, aquasecurityv1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			t.Fatal(err)
		}
	}
	var k8sClient client.Client = &apiServerClient{Client: fake.NewClientBuilder().WithScheme(scheme).WithObjects(objs...).Build()}
	if c != nil {
		k8sClient = c(k8sClient)
	}
	recorder := record.NewFakeRecorder(10)
	return &AquaKubeEnforcerReconciler{Client: k8sClient, Scheme: scheme, Recorder: recorder}, recorder
}

func reconcileCR(r *AquaKubeEnforcerReconciler) (ctrl.Result, error) {
	return r.Reconcile(context.TODO(), ctrl.Request{NamespacedName: crKey})
}

func get(g *WithT, r *AquaKubeEnforcerReconciler, name string, obj client.Object) {
	g.Expect(r.Client.Get(context.TODO(), types.NamespacedName{Name: name, Namespace: testNamespace}, obj)).To(Succeed())
}

// apiServerClient does two things the API server does and the fake client doesn't: it drops the namespace of
// cluster-scoped objects, and it defaults the scope of webhook rules to "*"
type apiServerClient struct {
	client.Client
}

func clusterScoped(obj client.Object) bool {
	switch obj.(type) {
	case *admissionv1.ValidatingWebhookConfiguration, *admissionv1.MutatingWebhookConfiguration, *rbacv1.ClusterRole, *rbacv1.ClusterRoleBinding:
		return true
	}
	return false
}

func defaultRuleScopes(obj client.Object) {
	scope := admissionv1.AllScopes
	var rules [][]admissionv1.RuleWithOperations
	switch o := obj.(type) {
	case *admissionv1.ValidatingWebhookConfiguration:
		for _, w := range o.Webhooks {
			rules = append(rules, w.Rules)
		}
	case *admissionv1.MutatingWebhookConfiguration:
		for _, w := range o.Webhooks {
			rules = append(rules, w.Rules)
		}
	}
	for _, webhookRules := range rules {
		for i := range webhookRules {
			if webhookRules[i].Scope == nil {
				webhookRules[i].Scope = &scope
			}
		}
	}
}

func (c *apiServerClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object) error {
	if clusterScoped(obj) {
		key.Namespace = ""
	}
	return c.Client.Get(ctx, key, obj)
}

func (c *apiServerClient) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	if clusterScoped(obj) {
		obj.SetNamespace("")
		defaultRuleScopes(obj)
	}
	return c.Client.Create(ctx, obj, opts...)
}

func (c *apiServerClient) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	if clusterScoped(obj) {
		obj.SetNamespace("")
		defaultRuleScopes(obj)
	}
	return c.Client.Update(ctx, obj, opts...)
}

func (c *apiServerClient) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	if clusterScoped(obj) {
		obj.SetNamespace("")
	}
	return c.Client.Delete(ctx, obj, opts...)
}

// createFailingClient fails every Create of a ValidatingWebhookConfiguration with err
type createFailingClient struct {
	client.Client
	err error
}

func (c *createFailingClient) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	if _, ok := obj.(*admissionv1.ValidatingWebhookConfiguration); ok {
		return c.err
	}
	return c.Client.Create(ctx, obj, opts...)
}

func TestWebhookTimeout(t *testing.T) {
	g := NewWithT(t)
	g.Expect(webhookTimeout(0)).To(Equal(2))
	g.Expect(webhookTimeout(1)).To(Equal(1))
	g.Expect(webhookTimeout(30)).To(Equal(30))

	for _, timeout := range []int{0, 1, 2, 30} {
		g.Expect(checkWebhookTimeout("spec.validatingWebhookTimeout", timeout)).To(Succeed(), "timeout %d", timeout)
	}
	for _, timeout := range []int{-1, 31} {
		g.Expect(checkWebhookTimeout("spec.validatingWebhookTimeout", timeout)).To(MatchError(ContainSubstring("out of range")), "timeout %d", timeout)
	}
}

func TestReconcileNewCR(t *testing.T) {
	g := NewWithT(t)
	r, _ := newTestReconciler(t, nil, newTestCR())

	_, err := reconcileCR(r)
	g.Expect(err).NotTo(HaveOccurred())

	cr := &operatorv1alpha1.AquaKubeEnforcer{}
	get(g, r, crKey.Name, cr)
	g.Expect(cr.Spec.KubeEnforcerService.Replicas).To(Equal(int64(1)), "replicas written to the new CR")
	g.Expect(cr.Status.State).To(Equal(operatorv1alpha1.AquaDeploymentStatePending))

	deployment := &appsv1.Deployment{}
	get(g, r, consts.AquaKubeEnforcerName, deployment)
	g.Expect(*deployment.Spec.Replicas).To(Equal(int32(1)))

	secret := &corev1.Secret{}
	get(g, r, "kube-enforcer-ssl", secret)
	certs := &KubeEnforcerCertificates{CACert: secret.Data["ca.crt"], ServerCert: secret.Data["aqua_ke.crt"], ServerKey: secret.Data["aqua_ke.key"]}
	g.Expect(checkKECerts(certs, testNamespace)).To(BeEmpty(), "server certificate verifies against the stored CA")

	validating := &admissionv1.ValidatingWebhookConfiguration{}
	get(g, r, consts.AquaKubeEnforcerValidatingWebhookConfigurationName, validating)
	g.Expect(*validating.Webhooks[0].TimeoutSeconds).To(Equal(int32(2)))
	g.Expect(validating.Webhooks[0].ClientConfig.CABundle).To(Equal(secret.Data["ca.crt"]))

	mutating := &admissionv1.MutatingWebhookConfiguration{}
	get(g, r, consts.AquaKubeEnforcerMutatingWebhookConfigurationName, mutating)
	g.Expect(*mutating.Webhooks[0].TimeoutSeconds).To(Equal(int32(2)))
	g.Expect(mutating.Webhooks[0].ClientConfig.CABundle).To(Equal(secret.Data["ca.crt"]))

	// A second pass reuses the certificates
	_, err = reconcileCR(r)
	g.Expect(err).NotTo(HaveOccurred())
	secretAgain := &corev1.Secret{}
	get(g, r, "kube-enforcer-ssl", secretAgain)
	g.Expect(secretAgain.Data).To(Equal(secret.Data))
}

func TestReconcileWebhooksUseOwnTimeouts(t *testing.T) {
	g := NewWithT(t)
	cr := newTestCR()
	cr.Spec.ValidatingWebhookTimeout = 7
	cr.Spec.MutatingWebhookTimeout = 3
	r, _ := newTestReconciler(t, nil, cr)

	_, err := reconcileCR(r)
	g.Expect(err).NotTo(HaveOccurred())

	validating := &admissionv1.ValidatingWebhookConfiguration{}
	get(g, r, consts.AquaKubeEnforcerValidatingWebhookConfigurationName, validating)
	g.Expect(*validating.Webhooks[0].TimeoutSeconds).To(Equal(int32(7)))
	mutating := &admissionv1.MutatingWebhookConfiguration{}
	get(g, r, consts.AquaKubeEnforcerMutatingWebhookConfigurationName, mutating)
	g.Expect(*mutating.Webhooks[0].TimeoutSeconds).To(Equal(int32(3)))
}

func TestReconcileKeepsReplicasOfExistingCR(t *testing.T) {
	g := NewWithT(t)
	cr := newTestCR()
	cr.Spec.KubeEnforcerService = &operatorv1alpha1.AquaService{Replicas: 0}
	cr.Status.State = operatorv1alpha1.AquaDeploymentStateRunning
	r, _ := newTestReconciler(t, nil, cr)

	_, err := reconcileCR(r)
	g.Expect(err).NotTo(HaveOccurred())

	found := &operatorv1alpha1.AquaKubeEnforcer{}
	get(g, r, crKey.Name, found)
	g.Expect(found.Spec.KubeEnforcerService.Replicas).To(Equal(int64(0)))
	deployment := &appsv1.Deployment{}
	get(g, r, consts.AquaKubeEnforcerName, deployment)
	g.Expect(*deployment.Spec.Replicas).To(Equal(int32(0)))
}

// The certified operator sets no default pull secret, and the AquaCsp passes an empty one
func TestReconcileWithoutImagePullSecret(t *testing.T) {
	g := NewWithT(t)
	t.Setenv("CERTIFIED_MARKETPLACE", "true")
	r, _ := newTestReconciler(t, nil, newTestCR())

	_, err := reconcileCR(r)
	g.Expect(err).NotTo(HaveOccurred())
	_, err = reconcileCR(r)
	g.Expect(err).NotTo(HaveOccurred())

	deployment := &appsv1.Deployment{}
	get(g, r, consts.AquaKubeEnforcerName, deployment)
	g.Expect(deployment.Spec.Template.Spec.ImagePullSecrets).To(BeEmpty())
}

func TestReconcileLeavesUnchangedWebhooksAlone(t *testing.T) {
	g := NewWithT(t)
	r, _ := newTestReconciler(t, nil, newTestCR())
	_, err := reconcileCR(r)
	g.Expect(err).NotTo(HaveOccurred())

	validating := &admissionv1.ValidatingWebhookConfiguration{}
	get(g, r, consts.AquaKubeEnforcerValidatingWebhookConfigurationName, validating)
	mutating := &admissionv1.MutatingWebhookConfiguration{}
	get(g, r, consts.AquaKubeEnforcerMutatingWebhookConfigurationName, mutating)
	g.Expect(validating.OwnerReferences).To(BeEmpty())
	g.Expect(mutating.OwnerReferences).To(BeEmpty())

	_, err = reconcileCR(r)
	g.Expect(err).NotTo(HaveOccurred())
	validatingAgain := &admissionv1.ValidatingWebhookConfiguration{}
	get(g, r, consts.AquaKubeEnforcerValidatingWebhookConfigurationName, validatingAgain)
	g.Expect(validatingAgain.ResourceVersion).To(Equal(validating.ResourceVersion), "validating webhook not written again")
	mutatingAgain := &admissionv1.MutatingWebhookConfiguration{}
	get(g, r, consts.AquaKubeEnforcerMutatingWebhookConfigurationName, mutatingAgain)
	g.Expect(mutatingAgain.ResourceVersion).To(Equal(mutating.ResourceVersion), "mutating webhook not written again")
}

func TestReconcileReplacesCertsWithoutCA(t *testing.T) {
	g := NewWithT(t)
	old, err := createKECerts(testNamespace)
	g.Expect(err).NotTo(HaveOccurred())
	// Secret as written by older operator versions: no CA
	oldSecret := &corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: "kube-enforcer-ssl", Namespace: testNamespace},
		Data:       map[string][]byte{"aqua_ke.crt": old.ServerCert, "aqua_ke.key": old.ServerKey},
	}
	r, _ := newTestReconciler(t, nil, newTestCR(), oldSecret)

	_, err = reconcileCR(r)
	g.Expect(err).NotTo(HaveOccurred())

	secret := &corev1.Secret{}
	get(g, r, "kube-enforcer-ssl", secret)
	g.Expect(secret.Data["aqua_ke.crt"]).NotTo(Equal(old.ServerCert))
	certs := &KubeEnforcerCertificates{CACert: secret.Data["ca.crt"], ServerCert: secret.Data["aqua_ke.crt"], ServerKey: secret.Data["aqua_ke.key"]}
	g.Expect(checkKECerts(certs, testNamespace)).To(BeEmpty())

	validating := &admissionv1.ValidatingWebhookConfiguration{}
	get(g, r, consts.AquaKubeEnforcerValidatingWebhookConfigurationName, validating)
	g.Expect(validating.Webhooks[0].ClientConfig.CABundle).To(Equal(secret.Data["ca.crt"]))
}

func TestCheckKECerts(t *testing.T) {
	g := NewWithT(t)
	certs, err := createKECerts(testNamespace)
	g.Expect(err).NotTo(HaveOccurred())

	g.Expect(checkKECerts(certs, testNamespace)).To(BeEmpty())
	g.Expect(checkKECerts(certs, "other")).To(ContainSubstring("doesn't verify"))
	g.Expect(checkKECerts(&KubeEnforcerCertificates{ServerCert: certs.ServerCert, ServerKey: certs.ServerKey}, testNamespace)).To(Equal("no CA certificate"))

	other, err := createKECerts(testNamespace)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(checkKECerts(&KubeEnforcerCertificates{CACert: other.CACert, ServerCert: certs.ServerCert, ServerKey: certs.ServerKey}, testNamespace)).To(ContainSubstring("doesn't verify"))
}

func TestReconcileUpdatesWebhookOnDrift(t *testing.T) {
	g := NewWithT(t)
	r, _ := newTestReconciler(t, nil, newTestCR())
	_, err := reconcileCR(r)
	g.Expect(err).NotTo(HaveOccurred())

	validating := &admissionv1.ValidatingWebhookConfiguration{}
	get(g, r, consts.AquaKubeEnforcerValidatingWebhookConfigurationName, validating)
	want := validating.Webhooks[0].ClientConfig.CABundle
	validating.Webhooks[0].ClientConfig.CABundle = []byte("old CA")
	validating.Webhooks[0].TimeoutSeconds = nil
	validating.Webhooks[0].Rules[0].Resources = []string{"pods"}
	g.Expect(r.Client.Update(context.TODO(), validating)).To(Succeed())

	_, err = reconcileCR(r)
	g.Expect(err).NotTo(HaveOccurred())

	updated := &admissionv1.ValidatingWebhookConfiguration{}
	get(g, r, consts.AquaKubeEnforcerValidatingWebhookConfigurationName, updated)
	g.Expect(updated.Webhooks[0].ClientConfig.CABundle).To(Equal(want))
	g.Expect(*updated.Webhooks[0].TimeoutSeconds).To(Equal(int32(2)))
	g.Expect(updated.Webhooks[0].Rules[0].Resources).To(ContainElement("deployments"))
}

func TestClusterObjectChangeQueuesCR(t *testing.T) {
	g := NewWithT(t)
	r, _ := newTestReconciler(t, nil, newTestCR())
	want := []reconcile.Request{{NamespacedName: crKey}}

	for _, obj := range []client.Object{
		&admissionv1.ValidatingWebhookConfiguration{ObjectMeta: metav1.ObjectMeta{Name: consts.AquaKubeEnforcerValidatingWebhookConfigurationName}},
		&admissionv1.MutatingWebhookConfiguration{ObjectMeta: metav1.ObjectMeta{Name: consts.AquaKubeEnforcerMutatingWebhookConfigurationName}},
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: consts.AquaKubeEnforcerName}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: consts.AquaKubeEnforcerName}},
		&rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: consts.AquaKubeEnforcerSAClusterReaderRoleBind}},
	} {
		g.Expect(r.requestsForClusterObject(obj)).To(Equal(want), "%T %s", obj, obj.GetName())
	}
	g.Expect(r.requestsForClusterObject(&admissionv1.ValidatingWebhookConfiguration{ObjectMeta: metav1.ObjectMeta{Name: "other-webhook"}})).To(BeEmpty())
}

func TestReconcileOutOfRangeTimeoutFails(t *testing.T) {
	g := NewWithT(t)
	cr := newTestCR()
	cr.Spec.ValidatingWebhookTimeout = 31
	r, recorder := newTestReconciler(t, nil, cr)

	result, err := reconcileCR(r)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(result).To(Equal(ctrl.Result{}))

	found := &operatorv1alpha1.AquaKubeEnforcer{}
	get(g, r, crKey.Name, found)
	g.Expect(found.Status.State).To(Equal(operatorv1alpha1.AquaDeploymentStateFailed))
	g.Expect(found.Status.Message).To(ContainSubstring("spec.validatingWebhookTimeout: 31 is out of range"))
	g.Expect(recorder.Events).To(HaveLen(1))
	g.Expect(<-recorder.Events).To(ContainSubstring("Warning Failed spec.validatingWebhookTimeout"))
	err = r.Client.Get(context.TODO(), types.NamespacedName{Name: consts.AquaKubeEnforcerValidatingWebhookConfigurationName}, &admissionv1.ValidatingWebhookConfiguration{})
	g.Expect(errors.IsNotFound(err)).To(BeTrue(), "nothing is created for a Failed CR")

	// Same generation: no retry, no new event
	_, err = reconcileCR(r)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(recorder.Events).To(BeEmpty())

	// The user fixes the CR: the API server bumps the generation, and the next pass proceeds
	get(g, r, crKey.Name, found)
	found.Spec.ValidatingWebhookTimeout = 10
	found.Generation = 2
	g.Expect(r.Client.Update(context.TODO(), found)).To(Succeed())

	_, err = reconcileCR(r)
	g.Expect(err).NotTo(HaveOccurred())
	get(g, r, crKey.Name, found)
	g.Expect(found.Status.State).To(Equal(operatorv1alpha1.AquaDeploymentStatePending))
	g.Expect(found.Status.Message).To(BeEmpty())
	validating := &admissionv1.ValidatingWebhookConfiguration{}
	get(g, r, consts.AquaKubeEnforcerValidatingWebhookConfigurationName, validating)
	g.Expect(*validating.Webhooks[0].TimeoutSeconds).To(Equal(int32(10)))
}

func TestReconcileRejectedObjectFails(t *testing.T) {
	g := NewWithT(t)
	invalid := errors.NewInvalid(schema.GroupKind{Group: "admissionregistration.k8s.io", Kind: "ValidatingWebhookConfiguration"},
		consts.AquaKubeEnforcerValidatingWebhookConfigurationName,
		field.ErrorList{field.Invalid(field.NewPath("webhooks").Index(0).Child("timeoutSeconds"), 0, "the timeout value must be between 1 and 30 seconds")})
	r, _ := newTestReconciler(t, func(c client.Client) client.Client {
		return &createFailingClient{Client: c, err: invalid}
	}, newTestCR())

	result, err := reconcileCR(r)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(result).To(Equal(ctrl.Result{}))

	found := &operatorv1alpha1.AquaKubeEnforcer{}
	get(g, r, crKey.Name, found)
	g.Expect(found.Status.State).To(Equal(operatorv1alpha1.AquaDeploymentStateFailed))
	g.Expect(found.Status.Message).To(ContainSubstring("timeoutSeconds"))
}

func TestReconcileTransientErrorRetries(t *testing.T) {
	g := NewWithT(t)
	conflict := errors.NewConflict(schema.GroupResource{Group: "admissionregistration.k8s.io", Resource: "validatingwebhookconfigurations"},
		consts.AquaKubeEnforcerValidatingWebhookConfigurationName, nil)
	r, recorder := newTestReconciler(t, func(c client.Client) client.Client {
		return &createFailingClient{Client: c, err: conflict}
	}, newTestCR())

	_, err := reconcileCR(r)
	g.Expect(errors.IsConflict(err)).To(BeTrue(), "returned for a retry with backoff")

	found := &operatorv1alpha1.AquaKubeEnforcer{}
	get(g, r, crKey.Name, found)
	g.Expect(found.Status.State).To(Equal(operatorv1alpha1.AquaDeploymentStatePending))
	g.Expect(recorder.Events).To(BeEmpty())
}

func TestFinalizerRemovesClusterObjects(t *testing.T) {
	g := NewWithT(t)
	r, _ := newTestReconciler(t, nil, newTestCR())
	_, err := reconcileCR(r)
	g.Expect(err).NotTo(HaveOccurred())

	cr := &operatorv1alpha1.AquaKubeEnforcer{}
	get(g, r, crKey.Name, cr)
	// No cluster reader binding exists outside OpenShift
	g.Expect(r.KubeEnforcerFinalizer(cr)).To(Succeed())

	for _, o := range []struct {
		name string
		obj  client.Object
	}{
		{consts.AquaKubeEnforcerValidatingWebhookConfigurationName, &admissionv1.ValidatingWebhookConfiguration{}},
		{consts.AquaKubeEnforcerMutatingWebhookConfigurationName, &admissionv1.MutatingWebhookConfiguration{}},
		{consts.AquaKubeEnforcerName, &rbacv1.ClusterRoleBinding{}},
		{consts.AquaKubeEnforcerName, &rbacv1.ClusterRole{}},
	} {
		err := r.Client.Get(context.TODO(), types.NamespacedName{Name: o.name, Namespace: testNamespace}, o.obj)
		g.Expect(errors.IsNotFound(err)).To(BeTrue(), "%T %s removed", o.obj, o.name)
	}
}

func TestFinalizerWithNothingCreated(t *testing.T) {
	g := NewWithT(t)
	r, _ := newTestReconciler(t, nil, newTestCR())

	// The ticket's state: the webhooks were never created
	g.Expect(r.KubeEnforcerFinalizer(newTestCR())).To(Succeed())
}

// KubeEnforcer finds its own Deployment by this label and name at start-up
func TestDeploymentHasKubeEnforcerLookupLabel(t *testing.T) {
	g := NewWithT(t)
	r, _ := newTestReconciler(t, nil, newTestCR())
	_, err := reconcileCR(r)
	g.Expect(err).NotTo(HaveOccurred())

	deployment := &appsv1.Deployment{}
	get(g, r, "aqua-kube-enforcer", deployment)
	g.Expect(deployment.Labels).To(HaveKeyWithValue("app", "aqua-kube-enforcer"))
}

func TestReconcileRemovesStaleConfigMapKeys(t *testing.T) {
	g := NewWithT(t)
	cr := newTestCR()
	cr.Spec.Infrastructure = &operatorv1alpha1.AquaInfrastructure{Platform: "kubernetes"}
	// Every current key, plus one that older operator versions wrote when Starboard is deployed and that
	// KubeEnforcer no longer reads
	stale := newAquaKubeEnforcerHelper(cr).CreateKEConfigMap(cr.Name, testNamespace, "aqua-csp-kube-enforcer",
		cr.Spec.Config.GatewayAddress, cr.Spec.Config.ClusterName)
	stale.Data["AQUA_WATCH_CONFIG_AUDIT_REPORT"] = "true"
	r, _ := newTestReconciler(t, nil, cr, stale)

	_, err := reconcileCR(r)
	g.Expect(err).NotTo(HaveOccurred())

	configMap := &corev1.ConfigMap{}
	get(g, r, "aqua-csp-kube-enforcer", configMap)
	g.Expect(configMap.Data).NotTo(HaveKey("AQUA_WATCH_CONFIG_AUDIT_REPORT"))
	g.Expect(configMap.Data).To(HaveKey("AQUA_PROMETHEUS_PORT"))
}
