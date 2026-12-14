// Intentionally vulnerable servlet used to test the scanner. Do not run.
import java.io.IOException;
import java.io.PrintWriter;
import java.security.MessageDigest;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import javax.crypto.Cipher;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class UserServlet extends HttpServlet {

    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String name = request.getParameter("name");
        try {
            Connection conn = DriverManager.getConnection("jdbc:mysql://localhost/app", "root", "root");
            Statement stmt = conn.createStatement();
            // SQL injection
            ResultSet rs = stmt.executeQuery("SELECT * FROM users WHERE name = '" + name + "'");
            PrintWriter out = response.getWriter();
            // Reflected XSS
            out.println("<p>User: " + name + "</p>");
        } catch (Exception e) {
            e.printStackTrace();
        }
    }

    public byte[] weakCrypto(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        return md.digest(data);
    }
}
