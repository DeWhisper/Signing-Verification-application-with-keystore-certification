import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
/**
 *  Simple Verifying class for verifyin signature object and 
 *  Usage: java VerifyHandler <data> <certificate> <signature>
 */
class VerifyHandler {
    /**
     * Main method for the class
     * @param args Data, certificate and signature object for verification
     */
    public static void main(String[] args) {
        // Checking for right amount of arguments
        if(args.length != 3){
            System.out.println("Invalid argument count");
            System.out.println("Usage: java VerifyHandler <data> <certificate> <signature>");
            System.exit(1);
        }
        
        String dataFile = args[0];
        String certificateFile = args[1];
        String signatureFile = args[2];
        
        // Making sure Data, Certificate and Signature file exist
        if(!Files.exists(Path.of(dataFile))){
            System.out.println("Error: data file does not exist.");
            System.exit(1);
        } else if(!Files.exists(Path.of(certificateFile))){
            System.out.println("Error: certificate file does not exist.");
            System.exit(1);
        } else if(!Files.exists(Path.of(signatureFile))){
            System.out.println("Error: signature file does not exist.");
            System.exit(1);
        }

        try {
            // Loading X509 Certificate from file
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            X509Certificate cert = (X509Certificate) cf.generateCertificate(Files.newInputStream(Path.of(certificateFile)));
            // Getting public key from Certificate
            PublicKey publicKey = cert.getPublicKey();

            // Reading data file and signature file to byte array
            byte[] data = Files.readAllBytes(Path.of(dataFile));
            byte[] signature = Files.readAllBytes(Path.of(signatureFile));

            // Creating Signature object, updating it with the public key and data
            Signature verifier = Signature.getInstance("SHA256withDSA");
            verifier.initVerify(publicKey);
            verifier.update(data);

            // Getting verification into the boolean isValid
            boolean isValid = verifier.verify(signature);

            // Output of verification
            if(isValid){
                System.out.println("----------------------------");
                System.out.println("Signature Status: VALID");
            } else {
                System.out.println("----------------------------");
                System.out.println("Signature Status: INVALID");
            }

        } catch (Exception e) {
            System.out.println("Error verifying: " + e.getMessage());
        }
        
    }
}