package cz.b2b.ext.crypto;

import jakarta.xml.soap.*;
import jakarta.xml.ws.handler.MessageContext;
import jakarta.xml.ws.handler.soap.SOAPHandler;
import jakarta.xml.ws.handler.soap.SOAPMessageContext;
import org.w3c.dom.Element;

import javax.xml.crypto.dom.DOMStructure;
import javax.xml.crypto.dsig.*;
import javax.xml.crypto.dsig.dom.DOMSignContext;
import javax.xml.crypto.dsig.keyinfo.KeyInfo;
import javax.xml.crypto.dsig.keyinfo.KeyInfoFactory;
import javax.xml.crypto.dsig.spec.C14NMethodParameterSpec;
import javax.xml.crypto.dsig.spec.TransformParameterSpec;
import javax.xml.namespace.QName;
import java.io.ByteArrayInputStream;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.*;

/**
 * Obecný JAX-WS {@link SOAPHandler} pro podepisování odchozích SOAP zpráv podle
 * specifikace OASIS WS-Security 1.0 (X.509 Certificate Token Profile).
 * <p>
 * Handler podepisuje tělo zprávy ({@code <soap:Body>}) a volitelně také časové
 * razítko ({@code <wsu:Timestamp>}). Zároveň z příchozích HTTP hlaviček
 * extrahuje globální identifikátor transakce ({@link Constants#XGTID}) a ukládá
 * jej do kontextu aktuálního vlákna ({@link ThreadLocal}).
 * </p>
 */
public class WSSecuritySignatureHandler implements SOAPHandler<SOAPMessageContext> {

public static final String XGTID_HEADER = "X-Global-Transaction-Id";

    // Vypnutí zalamování řádků (&#xd;) v Base64 podpisu
    static {
        System.setProperty("org.apache.xml.security.ignoreLineBreaks", "true");
        System.setProperty("com.sun.org.apache.xml.internal.security.ignoreLineBreaks", "true");
    }

    /**
     * Základní URI prefix pro jmenné prostory a identifikátory standardu OASIS
     * WS-Security 1.0.
     */
    private static final String OASIS_BASE = "http" + "://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-";
    /**
     * Jmenný prostor pro bezpečnostní rozšíření WS-Security ({@code wsse}).
     */
    private static final String WSSE_NS = OASIS_BASE + "wssecurity-secext-1.0.xsd";
    /**
     * Jmenný prostor pro pomocné utility a identifikátory WS-Security
     * ({@code wsu}).
     */
    private static final String WSU_NS = OASIS_BASE + "wssecurity-utility-1.0.xsd";
    /**
     * Identifikátor typu bezpečnostního tokenu pro X.509 v3 certifikát.
     */
    private static final String X509_TOKEN_TYPE = OASIS_BASE + "x509-token-profile-1.0#X509v3";
    /**
     * Identifikátor způsobu kódování binárních dat v SOAP zprávě (Base64).
     */
    private static final String BASE64_ENCODING = OASIS_BASE + "soap-message-security-1.0#Base64Binary";

    /**
     * Formátovač data a času v UTC zóně ({@code yyyy-MM-dd'T'HH:mm:ss'Z'})
     * vyžadovaný specifikací pro elementy {@code <wsu:Created>} a
     * {@code <wsu:Expires>}.
     */
    private static final DateTimeFormatter WSU_DATE_FORMATTER
            = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'").withZone(ZoneOffset.UTC);

    /**
     * Vláknově izolované úložiště pro hodnotu HTTP hlavičky
     * {@link Constants#XGTID} získané z poslední přijaté odpovědi serveru.
     */
    private static final ThreadLocal<String> lastGlobalTransactionId = new ThreadLocal<>();

    /**
     * Privátní klíč načtený z úložiště PKCS#12 ({@code .p12}), použitý k
     * vytvoření digitálního podpisu.
     */
    private final PrivateKey privateKey;
    /**
     * Veřejný X.509 certifikát načtený z úložiště PKCS#12 ({@code .p12}),
     * vkládaný do elementu {@code <wsse:BinarySecurityToken>}.
     */
    private final X509Certificate certificate;
    /**
     * Příznak volby kryptografických algoritmů: {@code true} pro SHA-256 /
     * RSA-SHA256, {@code false} pro starší SHA-1 / RSA-SHA1.
     */
    private final boolean useSha256;
    /**
     * Příznak určující, zda má být do hlavičky {@code <wsse:Security>} přidán a
     * digitálně podepsán element {@code <wsu:Timestamp>}.
     */
    private final boolean includeTimestamp;

    /**
     * Vytvoří novou instanci handleru s výchozím nastavením pro EET 2.0
     * (algoritmus RSA-SHA256, bez vkládání elementu {@code <wsu:Timestamp>}).
     *
     * @param p12Bytes Binární obsah certifikátu ve formátu PKCS#12
     * ({@code .p12}).
     * @param p12Password Heslo k privátnímu klíči a úložišti PKCS#12.
     * @throws Exception Pokud se certifikát nepodaří načíst nebo je heslo
     * nesprávné.
     */
    public WSSecuritySignatureHandler(byte[] p12Bytes, String p12Password) throws Exception {
        this(p12Bytes, p12Password, true, false);
    }

    /**
     * Vytvoří novou instanci handleru s kompletní konfigurací algoritmů a
     * časového razítka.
     *
     * @param p12Bytes Binární obsah certifikátu ve formátu PKCS#12
     * ({@code .p12}).
     * @param p12Password Heslo k privátnímu klíči a úložišti PKCS#12.
     * @param useSha256 {@code true} pro použití RSA-SHA256 (EET 2.0, moderní
     * služby), {@code false} pro starší RSA-SHA1.
     * @param includeTimestamp {@code true} pro vložení a podepsání
     * {@code <wsu:Timestamp>} s platností 5 minut (např. SÚKL, ČSSZ),
     * {@code false} bez časového razítka.
     * @throws Exception Pokud se certifikát nepodaří načíst, neobsahuje žádný
     * alias nebo je heslo nesprávné.
     */
    public WSSecuritySignatureHandler(byte[] p12Bytes, String p12Password, boolean useSha256, boolean includeTimestamp) throws Exception {
        this.useSha256 = useSha256;
        this.includeTimestamp = includeTimestamp;

        KeyStore ks = KeyStore.getInstance("PKCS12");
        ks.load(new ByteArrayInputStream(p12Bytes), p12Password.toCharArray());
        String alias = ks.aliases().nextElement();
        this.privateKey = (PrivateKey) ks.getKey(alias, p12Password.toCharArray());
        this.certificate = (X509Certificate) ks.getCertificate(alias);
    }

    /**
     * Vrátí hodnotu hlavičky {@link Constants#XGTID} z poslední odpovědi
     * zpracované v aktuálním vlákně.
     *
     * @return Identifikátor globální transakce, nebo {@code null}, pokud
     * hlavička v odpovědi nebyla.
     */
    public static String getLastGlobalTransactionId() {
        return lastGlobalTransactionId.get();
    }

    /**
     * Odstraní uloženou hodnotu {@link Constants#XGTID} z aktuálního vlákna
     * ({@link ThreadLocal}). Doporučuje se volat v bloku {@code finally} po
     * dokončení volání webové služby.
     */
    public static void clearLastGlobalTransactionId() {
        lastGlobalTransactionId.remove();
    }

    /**
     * Zpracovává odchozí i příchozí SOAP zprávy v rámci JAX-WS řetězce
     * handlerů.
     * <p>
     * U odchozí zprávy vyčistí předchozí ID transakce a podepíše zprávu metodou
     * {@link #signSoapMessage(SOAPMessage)}. U příchozí odpovědi extrahuje HTTP
     * hlavičky.
     * </p>
     *
     * @param context Kontext aktuální SOAP zprávy.
     * @return Vždy {@code true}, aby zpracování zprávy pokračovalo dál v
     * řetězci.
     * @throws RuntimeException Pokud dojde k chybě při podepisování odchozí
     * SOAP zprávy.
     */
    @Override
    public boolean handleMessage(SOAPMessageContext context) {
        Boolean outbound = (Boolean) context.get(MessageContext.MESSAGE_OUTBOUND_PROPERTY);
        if (outbound != null && outbound) {
            lastGlobalTransactionId.remove();
            try {
                signSoapMessage(context.getMessage());
            } catch (Exception e) {
                throw new RuntimeException("Chyba při podepisování WS-Security SOAP zprávy", e);
            }
        } else {
            extractResponseHeaders(context);
        }
        return true;
    }

    /**
     * Zpracovává chybové SOAP odpovědi (SOAP Fault) a extrahuje z nich HTTP
     * hlavičky (včetně {@link Constants#XGTID}) pro účely logování a
     * diagnostiky.
     *
     * @param context Kontext chybové SOAP zprávy.
     * @return Vždy {@code true}, aby zpracování chyby pokračovalo standardním
     * způsobem.
     */
    @Override
    public boolean handleFault(SOAPMessageContext context) {
        extractResponseHeaders(context);
        return true;
    }

    /**
     * Vyhledá v HTTP hlavičkách odpovědi položku odpovídající
     * {@link Constants#XGTID} (bez ohledu na velikost písmen) a uloží její
     * hodnotu do {@link #lastGlobalTransactionId}.
     *
     * @param context Kontext příchozí SOAP zprávy obsahující HTTP hlavičky.
     */
    private void extractResponseHeaders(SOAPMessageContext context) {
        @SuppressWarnings("unchecked")
        Map<String, List<String>> responseHeaders
                = (Map<String, List<String>>) context.get(MessageContext.HTTP_RESPONSE_HEADERS);

        if (responseHeaders != null) {
            for (Map.Entry<String, List<String>> entry : responseHeaders.entrySet()) {
                if (XGTID_HEADER.equalsIgnoreCase(entry.getKey())
                        && entry.getValue() != null && !entry.getValue().isEmpty()) {
                    lastGlobalTransactionId.set(entry.getValue().get(0));
                    break;
                }
            }
        }
    }

    /**
     * Sestaví hlavičku {@code <wsse:Security>}, vloží veřejný certifikát X.509
     * (a volitelně {@code <wsu:Timestamp>}) a vytvoří obalený XML-DSig podpis
     * nad elementem {@code <soap:Body>} pomocí exkluzivní kanonikalizace
     * (Exclusive C14N).
     * <p>
     * Obsahuje pojistku proti opakovanému podepsání téže zprávy při recyklaci
     * objektu {@code Dispatch} v poolu.
     * </p>
     *
     * @param soapMessage Odchozí SOAP zpráva určená k podepsání.
     * @throws Exception Pokud dojde k chybě při manipulaci se SOAP DOM stromem
     * nebo při výpočtu podpisu.
     */
    private void signSoapMessage(SOAPMessage soapMessage) throws Exception {
        SOAPPart soapPart = soapMessage.getSOAPPart();
        SOAPEnvelope envelope = soapPart.getEnvelope();
        SOAPHeader header = envelope.getHeader();
        if (header == null) {
            header = envelope.addHeader();
        }
        SOAPBody body = envelope.getBody();

        // Pojistka proti duplicitnímu podepsání při recyklaci Dispatch v poolu
        if (header.getElementsByTagNameNS(WSSE_NS, "Security").getLength() > 0) {
            return;
        }

        // 1. Přidání wsu:Id na <soap:Body>
        String bodyId = "Body-" + UUID.randomUUID().toString();
        envelope.addNamespaceDeclaration("wsu", WSU_NS);
        body.setAttributeNS(WSU_NS, "wsu:Id", bodyId);
        body.setIdAttributeNS(WSU_NS, "Id", true);

        // 2. Vytvoření <wsse:Security> se správným prefixem soap:mustUnderstand="1"
        SOAPElement securityElem = header.addChildElement("Security", "wsse", WSSE_NS);
        String soapPrefix = (envelope.getPrefix() != null && !envelope.getPrefix().isEmpty())
                ? envelope.getPrefix()
                : "soap";
        securityElem.setAttributeNS(
                SOAPConstants.URI_NS_SOAP_1_1_ENVELOPE,
                soapPrefix + ":mustUnderstand",
                "1"
        );

        // 3. Volitelné přidání <wsu:Timestamp> (platnost 5 minut)
        String timestampId = null;
        if (includeTimestamp) {
            timestampId = "TS-" + UUID.randomUUID().toString();
            SOAPElement timestampElem = securityElem.addChildElement("Timestamp", "wsu", WSU_NS);
            timestampElem.setAttributeNS(WSU_NS, "wsu:Id", timestampId);
            timestampElem.setIdAttributeNS(WSU_NS, "Id", true);

            Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);
            Instant expires = now.plus(5, ChronoUnit.MINUTES);

            SOAPElement createdElem = timestampElem.addChildElement("Created", "wsu", WSU_NS);
            createdElem.addTextNode(WSU_DATE_FORMATTER.format(now));

            SOAPElement expiresElem = timestampElem.addChildElement("Expires", "wsu", WSU_NS);
            expiresElem.addTextNode(WSU_DATE_FORMATTER.format(expires));
        }

        // 4. Vložení <wsse:BinarySecurityToken>
        String bstId = "X509-" + UUID.randomUUID().toString();
        SOAPElement bstElem = securityElem.addChildElement("BinarySecurityToken", "wsse");
        bstElem.setAttribute("EncodingType", BASE64_ENCODING);
        bstElem.setAttribute("ValueType", X509_TOKEN_TYPE);
        bstElem.setAttributeNS(WSU_NS, "wsu:Id", bstId);
        bstElem.setIdAttributeNS(WSU_NS, "Id", true);
        bstElem.addTextNode(Base64.getEncoder().encodeToString(certificate.getEncoded()));

        // 5. Výběr algoritmů (SHA-256 vs. SHA-1) a sestavení referencí k podpisu
        String digestAlg = useSha256 ? DigestMethod.SHA256 : DigestMethod.SHA1;
        String signatureAlg = useSha256 ? SignatureMethod.RSA_SHA256 : SignatureMethod.RSA_SHA1;

        XMLSignatureFactory sigFactory = XMLSignatureFactory.getInstance("DOM");
        List<Reference> references = new ArrayList<>();

        // Reference na <soap:Body>
        references.add(sigFactory.newReference(
                "#" + bodyId,
                sigFactory.newDigestMethod(digestAlg, null),
                Collections.singletonList(sigFactory.newTransform(CanonicalizationMethod.EXCLUSIVE, (TransformParameterSpec) null)),
                null,
                null
        ));

        // Volitelná reference na <wsu:Timestamp>
        if (timestampId != null) {
            references.add(sigFactory.newReference(
                    "#" + timestampId,
                    sigFactory.newDigestMethod(digestAlg, null),
                    Collections.singletonList(sigFactory.newTransform(CanonicalizationMethod.EXCLUSIVE, (TransformParameterSpec) null)),
                    null,
                    null
            ));
        }

        SignedInfo signedInfo = sigFactory.newSignedInfo(
                sigFactory.newCanonicalizationMethod(CanonicalizationMethod.EXCLUSIVE, (C14NMethodParameterSpec) null),
                sigFactory.newSignatureMethod(signatureAlg, null),
                references
        );

        // 6. Odkaz na certifikát ve <wsse:SecurityTokenReference>
        Element strElem = soapPart.createElementNS(WSSE_NS, "wsse:SecurityTokenReference");
        Element refElem = soapPart.createElementNS(WSSE_NS, "wsse:Reference");
        refElem.setAttribute("URI", "#" + bstId);
        refElem.setAttribute("ValueType", X509_TOKEN_TYPE);
        strElem.appendChild(refElem);

        KeyInfoFactory kif = sigFactory.getKeyInfoFactory();
        KeyInfo keyInfo = kif.newKeyInfo(Collections.singletonList(new DOMStructure(strElem)));

        // 7. Vytvoření podpisu
        DOMSignContext signContext = new DOMSignContext(privateKey, securityElem);
        signContext.putNamespacePrefix(XMLSignature.XMLNS, "ds");
        XMLSignature signature = sigFactory.newXMLSignature(signedInfo, keyInfo);
        signature.sign(signContext);
        soapMessage.saveChanges();
    }

    /**
     * Vrací množinu kvalifikovaných názvů SOAP hlaviček, které tento handler
     * zpracovává. Slouží JAX-WS běhovému prostředí k vyhodnocení atributu
     * {@code soap:mustUnderstand}.
     *
     * @return Množina obsahující kvalifikovaný název hlavičky
     * {@code <wsse:Security>}.
     */
    @Override
    public Set getHeaders() {
        return Collections.singleton(new QName(WSSE_NS, "Security"));
    }

    /**
     * Uvolní případné zdroje na konci životního cyklu zpracování zprávy (v této
     * implementaci prázdné).
     *
     * @param context Kontext zprávy.
     */
    @Override
    public void close(MessageContext context) {
    }
}
