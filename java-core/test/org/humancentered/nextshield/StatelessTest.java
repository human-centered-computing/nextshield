package org.humancentered.nextshield;
import java.util.List;
import java.util.Arrays;
public class StatelessTest {
 static int n;
 static void check(boolean b){if(!b)throw new AssertionError("control "+(n+1)); n++;}
 static void reject(Runnable r){try{r.run();}catch(IllegalArgumentException ex){n++;return;}throw new AssertionError("control "+(n+1));}
 public static void main(String[] args){
  var key=new byte[32]; Arrays.fill(key,(byte)41);
  PrivacyShield.Authenticate a=c->switch(c){
   case "owner"->new PrivacyShield.Actor(PrivacyShield.ActorType.USER,"test-tenant","fixture-user");
   case "other"->new PrivacyShield.Actor(PrivacyShield.ActorType.USER,"test-tenant","other");
   case "tenant"->new PrivacyShield.Actor(PrivacyShield.ActorType.USER,"other-tenant","fixture-user");
   default->null;
  };
  var s=new PrivacyShield(a,key);
  var terms=List.<String>of();
  String original="Ad Soyad: Örnek İnsan\nE-posta: ornek@example.invalid\nKurum üyeliği: Deneme Topluluğu";
  var normal=s.encode("owner",original,terms,null);
  var deep=s.encode("owner",original,terms,"deep");
  check(normal.mode()==PrivacyShield.Mode.NORMAL);
  check(!normal.maskedText().contains("ornek@example.invalid"));
  check(normal.maskedText().contains("Deneme Topluluğu"));
  check(!deep.maskedText().contains("Deneme Topluluğu"));
  check(!deep.receipt().contains("Örnek İnsan"));
  var restarted=new PrivacyShield(a,key);
  String processed="Rapor\n"+deep.maskedText();
  check(restarted.restore("owner",original,deep.maskedText(),processed,terms,"deep",deep.receipt()).equals("Rapor\n"+original));
  reject(()->restarted.restore("owner",original.replace("Örnek","Başka"),deep.maskedText(),processed,terms,"deep",deep.receipt()));
  reject(()->restarted.restore("owner",original,normal.maskedText(),processed,terms,"deep",deep.receipt()));
  reject(()->restarted.restore("owner",original,deep.maskedText(),processed,terms,"normal",deep.receipt()));
  reject(()->restarted.restore("other",original,deep.maskedText(),processed,terms,"deep",deep.receipt()));
  reject(()->restarted.restore("tenant",original,deep.maskedText(),processed,terms,"deep",deep.receipt()));
  reject(()->restarted.restore("owner",original,deep.maskedText(),processed.replace("[NS_PII_","[NS_PX_"),terms,"deep",deep.receipt()));
  reject(()->restarted.restore("owner",original,deep.maskedText(),processed+"[NS_PII_00000000000000000000000000000000_0123]",terms,"deep",deep.receipt()));
  reject(()->restarted.restore("owner",original,deep.maskedText(),processed+processed,terms,"deep",deep.receipt()));
  reject(()->restarted.restore("owner",original,deep.maskedText(),processed,List.of("Rapor","Kurum üyeliği"),"deep",deep.receipt()));
  reject(()->restarted.restore("missing",original,deep.maskedText(),processed,terms,"deep",deep.receipt()));
  reject(()->new PrivacyShield(a,new byte[32]).restore("owner",original,deep.maskedText(),processed,terms,"deep",deep.receipt()));
  String once=s.sanitize("owner",original,PrivacyShield.Mode.DEEP);
  check(once.equals("Ad Soyad: [NS_REDACTED]\nE-posta: [NS_REDACTED]\nKurum üyeliği: [NS_REDACTED]"));
  check(s.sanitize("owner",original,PrivacyShield.Mode.NORMAL).contains("Deneme Topluluğu"));
  check(s.sanitize("owner",original,PrivacyShield.Mode.DEEP).equals(once));
  reject(()->s.sanitize("missing",original,PrivacyShield.Mode.DEEP));
  reject(()->s.sanitize("owner",original,null));
  reject(()->s.sanitize("owner","x".repeat(16_001),PrivacyShield.Mode.DEEP));
  System.out.println("Stateless NextShield synthetic controls passed: "+n);
 }
}
