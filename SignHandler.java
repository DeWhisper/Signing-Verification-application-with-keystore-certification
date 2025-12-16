import java.io.FileOutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.cert.Certificate;

/**
 * NOTE:
 * On newer JDK versions, a keystore with extension .jks might still use
 * PKCS12 internally. If the SignHandler fails to load the key, try
 * specifying the keystore type explicitly (" -storetype JKS "")
 * Tested with: keytool -genkeypair -alias mykey -keyalg DSA -keysize 1024 -keystore mykeystore.jks -storetype JKS -storepass mypass -keypass mykeypass
 * Created: data.txt with data contents
 * Then ran: java SignHandler mykeystore.jks mypass mykey mykeypass data.txt cert.cer signature.sig
 */

/**
 * Class for creating a digital signature and certificate for a file, based upon the keys stored in keystore
 * Usage: Usage: java SignHandler <keystore> <keystore_password> <alias> <key_password> <data> <certificate> <signature>
 */
public class SignHandler {
    /**
     * Main Method for application
     * @param args keystore file and its properties (password et cetera) aswell as output files (certificate & signature)
     */
    public static void main(String[] args) {
        // Checking for valid amount of args
        if(args.length != 7){
            System.out.println("Invalid argument count");
            System.out.println("Usage: java SignHandler <keystore> <keystore_password> <alias> <key_password> <data> <certificate> <signature>");
            System.exit(1);
        }

        String keystoreFile = args[0];
        String keystorePass = args[1];
        String alias = args[2];
        String keyPass = args[3];
        String dataFile = args[4];
        String certFile = args[5];
        String signFile = args[6];

        // Checking for missing files or already existing output files
        if(!Files.exists(Path.of(keystoreFile)) || !Files.exists(Path.of(dataFile))){
            System.out.println("Error: Keystore file or data file are missing.");
            System.exit(1);
        } else if(Files.exists(Path.of(certFile)) || Files.exists(Path.of(signFile))){
            System.out.println("Error: Certificate file or Signature file already exist.");
            System.exit(1);
        }
        
        try {
            // Loading keystore explicitly as JKS and retrieving private key for signing
            KeyStore keyStore = KeyStore.getInstance("JKS");
            keyStore.load(Files.newInputStream(Path.of(keystoreFile)), keystorePass.toCharArray());
            PrivateKey privateKey = (PrivateKey) keyStore.getKey(alias, keyPass.toCharArray());
            
            // Retrieve certificate containing the public key
            Certificate certificate = keyStore.getCertificate(alias);

            // Reading data from datafile (For larger files it should be a stream)
            byte[] data = Files.readAllBytes(Path.of(dataFile));

            // Creating signature object, based on data with private key
            Signature signer = Signature.getInstance("SHA256withDSA");
            signer.initSign(privateKey);
            signer.update(data);

            // Creating digital signature
            byte[] signature = signer.sign();

            // Writing Certificate to outputfile
            try(FileOutputStream certOutput = new FileOutputStream(certFile)){
                certOutput.write(certificate.getEncoded());
            }

            // Writing Signature to outputfile
            try(FileOutputStream signOutput = new FileOutputStream(signFile)){
                signOutput.write(signature);
            }

        } catch (Exception e) {
            System.out.println("An Error Occured: " + e.getMessage());
            e.printStackTrace();
        }
    }
}