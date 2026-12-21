# Sourced by /etc/profile. Ubuntu normally already includes /usr/bin.
case ":${PATH-}:" in
    *:/usr/bin:*|*:/usr/bin/:*) ;;
    *) export PATH="${PATH:+$PATH:}/usr/bin" ;;
esac
